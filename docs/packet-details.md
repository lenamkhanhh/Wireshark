# Dữ liệu đối chiếu bổ sung

Các bảng dưới đây được xuất trực tiếp bằng TShark từ hai capture nộp. Đây là bảng trường/byte, không phải ảnh chụp giao diện Wireshark.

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
