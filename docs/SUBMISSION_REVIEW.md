# Đối chiếu rubric bộ nộp hiện hành

Đối chiếu với `Project2_Wireshark_HK1_2627.docx`. Bảng sau là phạm vi đã đáp ứng và bằng chứng, không phải điểm giảng viên đã chấm. Thông số/hash và kết quả kiểm tra cuối: [FINAL_HD_REVIEW.md](FINAL_HD_REVIEW.md).

| Mục rubric | Điểm tối đa | Phần đáp ứng / bằng chứng |
|---|---:|---|
| P1 Capture & Console | 6 | Phiên DNS54 đầy đủ UDP/forced TCP/hai fallback; transcript tương tác đầy đủ trong phụ lục A. |
| TN1 DNS/UDP | 7 | Câu1.1–1.5: cổng/vai trò, header/flags, QNAME, RR, size/RTT; 4 ảnh DNS/UDP. |
| TN2 Forced TCP | 7 | Câu2.1–2.3: handshake, port53, prefix2byte, teardown, so sánh nội dung; 3 ảnh TCP. |
| TN3 So sánh UDP/TCP | 6 | Câu3.1–3.3: phạm vi đếm rõ, packet/wire/header/time tính lại; tách RTT và handshake. |
| TN4 TC/Fallback | 6 | Câu4.1–4.5: rootNS/A, chuỗi31–37 và43–49, TC/AA/RA, recursion/referral, timing. |
| TN5 Referral/Reflection | 4 | Câu5.1–5.4: frame49, NS/A/AAAA/glue, tổng520byte, DNS privacy. |
| TN6 Kết nối SMTP | 6 | Câu6.1–6.3: cổng/vai trò, SYN/ACK, MSS1460/1363, greeting server. |
| TN7 Seq/ACK | 6 | Câu7.1–7.3: ACK50, SYN chiếm sequence, Seq+Len hai chiều; ảnh ACK31/85 thật. |
| TN8 SMTP/Security | 9 | Câu8.1–8.4: 19 payload packet, dialogue/reply classes, envelope/header, DATA marker/IMF, AUTH/TLS. |
| TN9 Retransmission/Close | 6 | Câu9.1–9.3: retrans14/15, ACK/TSecr16/17, giới hạn nguyên nhân, FIN42/44. |
| P3 Capture & Console | 5 | Cả hai trace trong capture188; console ghi OS, command và output. |
| TN10 UDP Probes | 6 | Câu10.1–10.3: host/TTL/port, 60 probe, burst trước reply đầu, manpage và DNS dissect nhầm. |
| TN11 Time Exceeded | 6 | Câu11.1–11.4: ICMP type/code, quote matching, RTT, dấu*, absence type3, multipath. |
| TN12 ICMP Probes | 5 | Câu12.1–12.3: ICMP/ID/seq/TTL, 50 request, đíchTTL13, so sánh Windows tracert. |
| TN13 So sánh trace | 5 | Câu13.1–13.3: bảng đo, UDP chưa chứng minh tới đích/DNS service, chính sách lọc và lựa chọn ICMP. |
| Chất lượng/Định dạng | 10 | Bìa/mục lục, 46 câu, 30 ảnh đánh dấu, cỡ chữ thống nhất, ZIP đúng3tệp; kiểm toàn bộ trang. |

Tổng rubric: 100 điểm. Không còn phát hiện câu hỏi hay ảnh bắt buộc bị thiếu sau lượt rà; các giới hạn đo thực tế vẫn được trình bày trong báo cáo.
