# Dữ liệu đối chiếu bổ sung

Các số DNS dưới đây được đo bằng TShark từ phiên xác minh 54 frame trong `Package/dns_udp_tcp.pcapng`; số ICMP thuộc capture traceroute độc lập. Không dùng chung số frame giữa hai capture. Số đo DNS có thể tái lập bằng `python scripts/measure_primary_dns.py`, kết quả máy đọc được tại `docs/primary-dns-metrics.json`.

## Root QNAME (DNS frame 25)

| Thành phần | Offset trong DNS message (từ 0) | Byte trên dây | Ý nghĩa |
|---|---:|---|---|
| Header | 0–11 | `78 fb 01 00 00 01 00 00 00 00 00 00` | ID, flags và bốn section counts |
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

## Kết quả kiểm tra thời gian DNS

| Mốc đo | Frames | ms |
|---|---|---:|
| UDP A query → response | 1→2 | 136.952499 |
| UDP A đầu → AAAA response cuối | 1→4 | 234.500644 |
| Forced TCP A query → response | 8→11 | 46.830341 |
| Forced TCP SYN → A response | 5→11 | 106.729129 |
| Forced TCP SYN → AAAA response cuối | 5→22 | 310.170904 |
| Root fallback lần đầu | 31→37 | 408.853101 |
| Root fallback `set debug` | 43→49 | 491.526110 |

## Kích thước RR sau nén tên trên dây

| Message / thành phần | Số RR | Tổng byte trên dây |
|---|---:|---:|
| Root frame 49: header + Question | — | 28 |
| Root Authority: NS | 8 | 140 |
| Root Additional: A | 8 | 128 |
| Root Additional: AAAA | 8 | 224 |
| Tổng DNS root frame 49 | 24 | 520 |
| Google frame 2: header + Question | — | 28 |
| Google Answer: A | 3 | 48 |
| Tổng DNS Google frame 2 | 3 | 76 |

Số byte RR gồm NAME đã nén, TYPE, CLASS, TTL, RDLENGTH và RDATA; không chỉ RDATA. Hai byte tiền tố TCP nằm ngoài DNS message 520 byte. UDP referral frames 32/44 có DNS body 492 byte, ít hơn bản TCP 28 byte (một AAAA RR), và đặt TC=1. UDP length 500 bao gồm header UDP 8 byte.

## Kiểm tra phạm vi và tính toàn vẹn DNS

Capture DNS có **54 frame**, SHA-256 `3f4d823014e3937f80e982ce1619057f4d70a2b9aa0c32222d18349e20250453`. Toàn bộ phiên được đối chiếu với transcript `logs/verified-dns-20261208/nslookup-session.txt`: UDP A/AAAA **1/2, 3/4**; forced TCP A/AAAA **8/11, 19/22**; tìm root NS và địa chỉ **25/28, 29/30**; fallback đầu **31/32→36/37**, fallback debug **43/44→48/49**. Cả hai fallback có TCP response và đóng kết nối đầy đủ.

Step 2 gồm frames 1–4: **4 frame, 393 wire byte, 112 IP+UDP header byte**. Toàn Step 3 gồm TCP streams 0/1: **22 frame, 1717 wire byte, 1176 IP+TCP header byte**. Root NS query UDP frame 25 xen giữa các frame cuối của stream 1 nhưng không thuộc Step 3. Chỉ các frame mang DNS của Step 3 (8/11/19/22) có **4 frame, 497 wire byte, 208 header byte**; không dùng số này thay cho chi phí TCP đầy đủ.
