# Rà cuối theo đề và rubric — cập nhật 08/12/2026

Đối chiếu đề gốc DOCX, ba phần phân tích, hai capture trong Package, capture SMTP thầy cho và manifest ảnh. Không chấm điểm thay giảng viên. Các bảng byte/trường được phân biệt với ảnh chụp GUI thật.

## Kết luận

Bản trình bày hiện hành đã làm lại toàn bộ 30 ảnh PNG 3840×2400, cùng theme sáng/font; bìa theo mẫu OOP, body Times New Roman 11 pt, caption căn giữa. Console hoặc trích SMTP offline đi liền từng hình và cùng trang với caption. Biên bản mới nhất và hash bộ nộp: `docs/FINAL_HD_REVIEW.md`.

Báo cáo có câu trả lời cho cả 13 thí nghiệm, các bảng bắt buộc, console và 30 ảnh Wireshark được đánh dấu. Ngày 08/12 đã bổ sung ảnh GUI thật cho QNAME root `00` (TN4) và Echo probe đầu/cuối (TN12), chụp trong màn hình ảo WSL tách khỏi Windows. Bảng byte/trường vẫn được giữ để đối chiếu, không dùng thay ảnh GUI.

Capture DNS hiện có 100 frame thuộc hai lần đo. Giữ nguyên 46 frame cũ cùng hai giới hạn của lần cũ: console forced TCP timeout và thiếu response debug cuối. Lần xác minh mới (47–100) có console TCP thành công và đủ cả hai root fallback (77/78→82/83, 89/90→94/95). Không dùng phiên mới để thay đổi lịch sử phiên cũ hay tính thời gian xuyên hai phiên. Bộ phân tích DNS đã sửa và qua 8 kiểm tra hồi quy; danh sách 18 response của capture ghép khớp TShark. Không khẳng định điểm số thay giảng viên.

## Đối chiếu từng câu hỏi

| Mục trong đề | Câu trả lời và bằng chứng hiện có | Trạng thái |
|---|---|---|
| TN1.1: frame/transport/ports, vai trò, cổng tạm, setup | Frames 3/4; UDP 44185↔53; không bắt tay | Có |
| TN1.2: query header, ý nghĩa, ghép response | ID 0x92ee, flags0x0100, counts1/0/0/0; ảnh query UDP mới | Có |
| TN1.3: Question name/type/class và bytes | tuoitre.vn, A/IN; ảnh đúng frame3 và hex QNAME | Có |
| TN1.4: mọi flag response và recursion | Frame4 QR/Opcode/AA/TC/RD/RA/RCODE | Có |
| TN1.5: tất cả RR, TTL, lengths và RTT | Ba A/IN TTL300; UDP36/84, RTT61.516264ms | Có |
| TN2.1: handshake/query/answer/close, bên đóng trước | Frames7/8/9,10/12,15/16/17 | Có |
| TN2.2: length prefix query/response, lý do | 28/76; ảnh query28 và response76 mới | Có |
| TN2.3: port, so sánh DNS message, phân lớp | Cổng53, RR giống, thứ tự RR khác; diễn giải vận chuyển | Có |
| TN3.1: bảng frame/bytes/headers/time | Phạm vi DNS-only và TCP-full tách riêng, loại UDP25 | Có, đã sửa |
| TN3.2: chênh lệch chi phí và nguyên nhân | DNS-only +104 frame bytes/+96 header bytes; full TCP20 frames | Có |
| TN3.3: console output có khác không | Có khác trong lần đo; không khẳng định output giống nhau | Có, giới hạn thật |
| TN4.1: root NS/name/encoding và root IP | Frame25, QNAME00; frame28/29 trả198.41.0.4; ảnh dns-root-qname.png | Có bảng byte và ảnh GUI byte riêng |
| TN4.2: sequence/timestamp UDP→TCP | Frames30–36 và bảng timestamp | Có |
| TN4.3: TC/AA/RA, size, counts UDP/TCP | UDP500/counts0/8/15; TCP DNS520/counts0/8/16 | Có |
| TN4.4: recursive/iterative bằng RD/RA | Query RD1 cả hai, resolver RA1, root RA0 | Có |
| TN4.5: ai chọn TCP, trigger và extra time | set vc so với TC; so mốc khởi đầu→response, nêu khác server | Có, đã sửa cách so |
| TN5.1: No answer dù có response, counts | Không có Answer, vẫn có referral0/8/16 | Có |
| TN5.2: zone, RR types, ý nghĩa, glue | vn; NS/A/AAAA; cách liên hệ nameserver | Có |
| TN5.3: số lượng/kích thước RR gây quá512 | Header+Q28, NS140, A128, AAAA224 =520; Google76 | Có, bảng byte bổ sung |
| TN5.4: plaintext vs DoT/DoH và ports | TCP không mã hóa; DoT853/DoH443 | Có |
| TN6.1: SMTP port/client/transport/lý do | 51319→25, TCP tin cậy/có thứ tự | Có |
| TN6.2: SYN, handshake, MSS | Frames1–3, MSS1460/1363 | Có |
| TN6.3: greeting và ai nói trước | Server greeting220 frame4 | Có |
| TN7.1: ACK220 và payload length | Frame4 len49/Seq1, frame5 ACK50; ảnh mới | Có |
| TN7.2: extra sequence byte là gì, client Seq1 | Không phải application byte; SYN tiêu thụ sequence space | Có, đã viết rõ |
| TN7.3: seq+len hai chiều | HELO1+30=31, reply50+35=85 | Có |
| TN8.1: số packet, toàn bộ dialogue/reply classes | 19 packet, bảng đầy đủ; 2xx/3xx/4xx/5xx | Có |
| TN8.2: envelope/header dùng làm gì | MAIL/RCPT so với From/To sau DATA | Có |
| TN8.3: marker và IMF ở packet nào | Frame34,2e0d0a và IMF reassembly | Có |
| TN8.4: eavesdropping, STARTTLS/submission/ports | Plaintext, TLS,587/465; không bịa AUTH trong capture | Có |
| TN9.1: flags15/17 và gói trùng | Retransmit15↔14, DupACK17↔16 | Có |
| TN9.2: original14 có mất không, ACK/TSecr | Original tới server; ACK16/TSecr14, ACK17/TSecr15 | Có, đã viết dứt khoát |
| TN9.3: ai FIN trước, sau reply nào, đóng thế nào | Sau221; serverFIN42,43ACK,44FIN,45ACK | Có |
| TN10.1: sáu UDP probe TTL/ports/payload và man -p | Frames1–6; man traceroute2.1.6 được kiểm tra tại WSL | Có |
| TN10.2: host/count trước reply/TTL cuối | Host172.27.85.97;15 probes trước frame16, TTL5 | Có, đã sửa |
| TN10.3: probe nào DNS-decoded, có phảiDNS không | Frame1 port53 bị dissect nhưng malformed; payload0x40–0x5f | Có, đã sửa |
| TN11.1: hop1/hop3 source/type/code/quote | Frames16/26, ICMP11/0 và quoted ports | Có |
| TN11.2: ghép probe/reply, tính RTT so console | 3→16:0.767ms;7→26:6.286ms | Có |
| TN11.3: hop sao, type3/11 quotes, timestamp/timeout | TTL10 frames45–47, không type3/quote11; filter0 ảnh | Có |
| TN11.4: multipath, router trả probe nào | TTL4 tuples↔frames29/30/34, cùng TTL hai router | Có |
| TN12.1: type/code, field đổi giữa probes | ICMP8/0, ID498; TTL/sequence tăng, bảng90/153/154; ảnh90/153 | Có bảng và ảnh GUI riêng đầu/cuối |
| TN12.2: kết thúc/TTL/hops | EchoReply từ8.8.8.8; consoleTTL13, tổng capture50 probes | Có, đã sửa tổng |
| TN12.3: tracert tương ứng lệnh nào | ICMP Echo; không có phép thử UDP -p | Có |
| TN13.1: bảng so sánh số hop/cuối/sao/probes/end | 20/13 hop; UDP60/ICMP50; phân biệt39 vị trí console | Có, đã sửa |
| TN13.2: UDP đến đích chưa, expected/observed, probe tớiDNS | Không có bằng chứng tớiđích; port53 probe1 hếtTTL hop1 | Có, không suy diễn |
| TN13.3: chính sách và chọn phương thức | Khác transport/ports, filtering/rate limit và mục tiêu đo | Có |

## Thay đổi số liệu trong lượt rà cuối

- ICMP tổng probe: **39 → 50** (39 vị trí được in quaTTL13, cộng11 probe đã phátTTL14–17).
- UDP A+AAAA query đầu→response cuối: **113.992 → 114.190239 ms**.
- So fallback với forced TCP dùng cùng mốc bắt đầu trao đổi→answer: **806.198598 − 105.107730 = 701.090868 ms**, không dùng query RTT52.879895ms để thay chi phí gồm bắt tay.
- Payload UDP traceroute là 32 byte từ **0x40 đến0x5f**, không bắt đầu ở ký tự A (0x41).
- 46 frame cũ giữ nguyên byte; bổ sung 54 frame thật từ phiên xác minh mới vào cuối capture. Không dựng hay sửa nội dung packet để hợp với kỳ vọng.

## Đóng gói và kiểm tra

ZIP phải chứa đúng một thư mục tên baMSSV, hai capture trong Package và PDF tênbaMSSV. Không chứa fileSMTP thầy cho trongZIP. Mã nguồn và ảnh gốc ở repo; PDF là bản có đánh dấu. `scripts/final_review.py` tái kiểm tra các số đếm, thời gian và bytequantrọng từ capture. Kiểm tra bố cục gồm render từng trang, điểm biên text/figure/table và sohash PDF trongZIP với bản xuất cuối.
