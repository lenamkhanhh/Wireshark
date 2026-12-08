# Phần 1 — Phân tích DNS qua UDP và TCP

## Phạm vi và quy ước đo

Toàn bộ phần này dùng một phiên `nslookup` xác minh ngày 08-12-2026: `Package/dns_udp_tcp.pcapng`, **54 frame**, và transcript `logs/verified-dns-20261208/nslookup-session.txt`. Phiên gồm UDP, `set vc`, tìm root và hai lần fallback, lần cuối bật `set debug`; mọi truy vấn đều có phản hồi. Frame đánh số từ 1, thời gian tương đối từ frame 1. Capture gốc không đặt capture filter, có 80 frame; bản nộp giữ đủ 54 frame thuộc phiên DNS, gồm cả bắt tay, ACK và đóng TCP. Các số đo được tính trực tiếp từ capture bằng TShark, lưu tại `docs/primary-dns-metrics.json`.

## Experiment 1 — DNS message qua UDP (Step 2)

**Câu 1.1 — Gói tin, endpoint và thiết lập kết nối.** Query/response A là frames **1/2**, dùng UDP giữa client `172.27.85.97:50860` và resolver `8.8.8.8:53`. Cổng đích 53 nhận diện dịch vụ DNS ở server; cổng tạm thời 50860 phân biệt socket của client và nhận reply. UDP không bắt tay, nên không có gói thiết lập kết nối trước query.

**Câu 1.2 — DNS query header và ghép phản hồi.** Frame 1 có Transaction ID **`0x6de3`**, Flags **`0x0100`**, Questions/Answer RRs/Authority RRs/Additional RRs **1/0/0/0**. ID nhận diện giao dịch; Flags cho biết loại message và các yêu cầu/trạng thái xử lý; bốn bộ đếm xác định số mục ở từng section. Query có một Question và chưa có RR ở ba section còn lại. Client ghép response frame 2 bằng ID, Question và cặp IP/cổng đảo chiều, thay vì chỉ dựa vào ID 16 bit.

**Câu 1.3 — Question và mã hóa tên.** Question là `tuoitre.vn`, Type **A (1)**, Class **IN (1)**. QNAME trên dây: `07 74 75 6f 69 74 72 65 02 76 6e 00`; byte `07` mở nhãn `tuoitre`, `02` mở nhãn `vn`, `00` kết thúc tên ở nhãn gốc rỗng.

**Câu 1.4 — Response flags và recursion.** Frame 2 có Flags **`0x8180`**: QR=1 (response), Opcode=0 (standard query), AA=0 (không khẳng định authoritative), TC=0 (không cắt), RD=1 (client yêu cầu recursion), RA=1 (server báo có hỗ trợ recursion), RCODE=0 (NoError). Chính client đặt RD trong query; resolver phản ánh RD và đặt RA trong response.

**Câu 1.5 — Answer RR, TTL, kích thước và thời gian.** Frame 2 trả ba RR dưới đây, mỗi RR có RDLENGTH 4 byte. TTL 300 giây là thời gian RR có thể được lưu trong cache, không phải IP TTL giới hạn số hop.

| Name | Type | Class | TTL (s) | Data |
|---|---|---|---:|---|
| tuoitre.vn | A | IN | 300 | 14.225.199.147 |
| tuoitre.vn | A | IN | 300 | 14.225.10.24 |
| tuoitre.vn | A | IN | 300 | 123.30.151.125 |

UDP length query/response là **36/84 byte**, gồm UDP header 8 byte; DNS message tương ứng 28/76 byte. Thời gian frame 1→2 là **136.952499 ms**. `nslookup` còn hỏi AAAA ở frames **3/4**: response không có AAAA Answer, có một SOA trong Authority, TTL 343 giây; query→response mất 95.963294 ms. Ảnh: [query header](../evidence/dns-udp-query-header.png), [response flags và UDP length](../evidence/dns-udp-flags.png), [A RR và TTL](../evidence/dns-udp-record.png), [QNAME bytes](../evidence/dns-question-encoding.png).

## Experiment 2 — Buộc DNS qua TCP (Step 3)

**Câu 2.1 — Bắt tay, trao đổi DNS và đóng kết nối.** TCP stream **0** nối `172.27.85.97:37684` với `8.8.8.8:53`. SYN/SYN-ACK/ACK là frames **5/6/7**, DNS A query/response **8/11**. Client đóng trước: FIN/ACK **14** (Seq 31, Ack 79), server FIN/ACK **15** (Seq 79, Ack 32), client ACK **16** (Seq 32, Ack 80). Trao đổi AAAA dùng stream **1**: SYN/SYN-ACK/ACK **13/17/18**, query/response **19/22**, đóng **24/26/27**.

**Câu 2.2 — Length prefix.** Trước DNS header, frame 8 có prefix **`00 1c` = 28 byte**, frame 11 có **`00 4c` = 76 byte**. TCP payload là 30/78 byte, gồm prefix 2 byte. TCP cung cấp luồng byte, nên prefix xác định ranh giới DNS message; UDP datagram đã có ranh giới riêng.

**Câu 2.3 — Cổng dịch vụ và phân lớp.** DNS/TCP cũng dùng server port **53**. A query/response dùng ID **`0xfafd`**, khác ID `0x6de3` của UDP, nhưng cùng Question A/IN `tuoitre.vn`, query Flags `0x0100`, response Flags `0x8180`, query counts 1/0/0/0 và response counts 1/3/0/0. Cả hai trả cùng ba A/IN, TTL 300; TCP đổi thứ tự hai địa chỉ đầu. DNS message giữ ý nghĩa ứng dụng, còn bắt tay, framing, ACK và đóng kết nối do lớp vận chuyển đảm nhiệm. Response AAAA frame 22 có một SOA Authority, TTL 476, không có AAAA Answer. Ảnh: [TCP session](../evidence/dns-tcp-session.png), [query Length 28](../evidence/dns-tcp-length28.png), [response Length 76](../evidence/dns-tcp-response76.png).

## Experiment 3 — So sánh UDP và TCP (Steps 2–3)

**Câu 3.1 — Bảng đối chiếu.** Mỗi lệnh `tuoitre.vn` ở hai bước đều phát sinh A và AAAA. Wire bytes là tổng `frame.len`; header bytes là tổng IP + UDP/TCP header, không gồm Ethernet hay DNS. Cột TCP đầy đủ gồm mọi frame của streams 0/1, cả ACK và đóng kết nối; đó là frames 5–27 **trừ UDP frame 25** xen giữa. Mốc thời gian kết thúc tại DNS response cuối, không phải FIN cuối.

| Số liệu, phạm vi A + AAAA | Step 2: UDP 1–4 | Step 3: TCP streams 0/1 |
|---|---:|---:|
| Số frame toàn bộ | 4 | 22 |
| Tổng wire bytes | 393 | 1,717 |
| IP + UDP/TCP header bytes | 112 | 1,176 |
| Query A → response A | 136.952499 ms (1→2) | 46.830341 ms (8→11) |
| Query A đầu → response AAAA cuối | 234.500644 ms (1→4) | 250.272116 ms (8→22) |
| Gói đầu → response cuối | 234.500644 ms (1→4) | 310.170904 ms (5→22) |

**Câu 3.2 — Chi phí và nguyên nhân.** Toàn bộ TCP A+AAAA tốn thêm **18 frame, 1,324 wire byte, 1,064 header byte**; thời gian quan sát tăng **75.670260 ms** khi tính từ gói đầu tới answer cuối. Nếu chỉ lấy bốn frame mang DNS **8/11/19/22**, TCP có 497 wire byte và 208 header byte: hơn UDP **104/96 byte**, phần chênh còn lại là bốn prefix 2 byte. Các frame bổ sung xuất phát từ bắt tay, ACK và đóng hai kết nối; TCP header cũng lớn hơn UDP header.

Riêng giao dịch A: UDP 1/2 có **2 frame, 188 wire byte, 56 header byte**; toàn stream TCP 0 có **11 frame, 850 wire byte, 588 header byte** — tăng **9 frame, 662/532 byte**. SYN 5→answer 11 mất **106.729129 ms**, gồm 59.898788 ms từ SYN đến query, nhưng vẫn ngắn hơn UDP A **30.223370 ms** ở lần đo này. Vì độ trễ mạng/cache biến động, chi phí bắt tay không đồng nghĩa mọi phép đo TCP đều chậm hơn UDP.

**Câu 3.3 — Kết quả người dùng nhìn thấy.** Transcript cho cả Step 2 và Step 3 đều in `Non-authoritative answer` và cùng ba địa chỉ A; chỉ thứ tự hai địa chỉ đầu đổi. Không có timeout. Người dùng nhận cùng nội dung phân giải dù cơ chế vận chuyển và chi phí trên dây khác nhau.

## Experiment 4 — UDP truncation và tự chuyển TCP (Steps 4–5)

**Câu 4.1 — Tìm root server.** `set type=ns` và tên **`.`** tạo query NS/IN frame **25**, response **28** có 13 NS Answer. QNAME root chỉ là byte **`00`** ở offset 12 trong DNS message, tiếp theo QTYPE `00 02`, QCLASS `00 01`. Chọn **`a.root-servers.net`**: A query/response **29/30** trả **`198.41.0.4`**, TTL **259181 giây**. Ảnh: [root QNAME bytes](../evidence/dns-root-qname.png), [root discovery và địa chỉ](../evidence/dns-root-discovery.png).

**Câu 4.2 — Trình tự và timestamp.** Sau `server 198.41.0.4`, lần hỏi A đầu tiên có chuỗi sau; thời gian tính từ frame 1:

| Sự kiện | Frame | Thời gian (s) |
|---|---:|---:|
| UDP query A | 31 | 1.241405423 |
| UDP response, TC=1 | 32 | 1.392589293 |
| TCP SYN | 33 | 1.393264171 |
| TCP SYN-ACK | 34 | 1.537123573 |
| TCP ACK | 35 | 1.537214177 |
| TCP DNS query A | 36 | 1.537281219 |
| TCP DNS response | 37 | 1.650258524 |

UDP dùng client port 59867, ID `0x8d8f`; TCP stream 2 dùng client port 51132, ID mới `0xf3fb`, server port vẫn 53. UDP RTT **151.183870 ms**, TCP DNS RTT **112.977305 ms**. Ảnh: [chuỗi UDP→TCP](../evidence/dns-root-fallback-sequence.png).

**Câu 4.3 — Flags, kích thước và số RR.** UDP response **32** có Flags `0x8300`, **TC=1, AA=0, RA=0**, RD=1, RCODE=0, counts Answer/Authority/Additional **0/8/15**. UDP length **500** gồm DNS body **492 byte**. TCP response **37** có Flags `0x8100`, **TC=0, AA=0, RA=0**, RD=1, RCODE=0, counts **0/8/16**; DNS message **520 byte**, prefix `02 08`, TCP payload **522 byte**. Ảnh: [TC và counts của UDP frame 32](../evidence/dns-root-truncated.png).

**Câu 4.4 — Recursive và iterative resolution.** Client đặt **RD=1** ở cả hai truy vấn. Resolver 8.8.8.8 trả **RA=1** cùng địa chỉ cần tìm; root trả **RA=0**, không thực hiện recursion, mà cung cấp referral tới zone `vn`. Resolver có thể tiếp tục hỏi các nameserver được giới thiệu theo cách iterative. RD là yêu cầu của client, không chứng minh root đã giải đệ quy.

**Câu 4.5 — Ai chọn TCP và thêm bao nhiêu thời gian?** Step 3 do người dùng đặt `set vc`, nên client dùng TCP ngay. Step 5 do `nslookup` tự quyết định retry TCP sau khi thấy **TC=1**; console in `Truncated, retrying in TCP mode`. Từ UDP query 31 tới TCP answer 37 mất **408.853101 ms**, dài hơn SYN 5→A answer 11 của forced TCP (**106.729129 ms**) **302.123972 ms**. Đây là chênh lệch quan sát giữa root và resolver khác nhau, không phải chi phí transport thuần trong một phép đo cùng server. Lần lặp với `set debug` cũng hoàn tất: UDP **43/44**, handshake **45/46/47**, TCP DNS **48/49**, đóng **52/53/54**; tổng 43→49 **491.526110 ms**.

## Experiment 5 — Kích thước referral và bảo mật DNS (`set debug`)

**Câu 5.1 — Vì sao có response nhưng “No answer”?** TCP response **49** của chính lần `set debug` có Answer/Authority/Additional **0/8/16**. Console báo `Can't find tuoitre.vn: No answer` vì không có A Answer cho tên cần tìm; response vẫn hợp lệ và chứa referral. UDP response 44 trước đó bị cắt, counts **0/8/15**. Cả hai lần fallback đều nhận TCP response, không phải thiếu phản hồi.

**Câu 5.2 — Zone, loại RR và glue.** Authority giới thiệu zone **`vn`** bằng tám NS: `c`, `a`, `e`, `g`, `b`, `d`, `f`, `h` dưới `dns-servers.vn`. NS chỉ máy chủ tên của zone. Additional chứa **8 A** (IPv4) và **8 AAAA** (IPv6), cung cấp địa chỉ để liên hệ các NS mà không cần tra cứu địa chỉ trước; các RR referral có TTL **172800 giây**. Tên, địa chỉ và TTL hiện đầy đủ trong console debug và [TCP referral frame 49](../evidence/dns-root-referral.png).

**Câu 5.3 — Giải thích giới hạn 512 byte bằng số đo.** Đếm NAME đã nén, TYPE, CLASS, TTL, RDLENGTH và RDATA trên dây của frame 49:

| Thành phần DNS | Số RR | Byte |
|---|---:|---:|
| Header + Question | — | 28 |
| Authority: NS | 8 | 140 |
| Additional: A | 8 | 128 |
| Additional: AAAA | 8 | 224 |
| Tổng referral DNS | 24 | **520** |

DNS message 520 byte vượt giới hạn UDP DNS truyền thống **512 byte**; prefix TCP 2 byte nằm ngoài con số này. UDP chỉ mang DNS 492 byte, thiếu một AAAA RR 28 byte và đặt TC=1. Không phải chính UDP length 500 vượt 512. Trong Step 2, response từ 8.8.8.8 chỉ có header + Question 28 byte và ba A RR 48 byte, tổng DNS **76 byte**, nên không cần truncation. Giới hạn 512 là DNS/UDP truyền thống, không phải trần chung cho UDP hay các trao đổi có EDNS.

**Câu 5.4 — Quyền riêng tư.** DNS qua UDP và TCP đều truyền rõ tên truy vấn; TCP thông thường không mã hóa nên không riêng tư hơn UDP. DNS over TLS mã hóa DNS bằng TLS, thường dùng **TCP/853**; DNS over HTTPS mang DNS trong HTTPS, thường dùng **443**. Các cách này bảo vệ nội dung trên đường truyền, nhưng không che hoàn toàn endpoint, thời điểm và lượng traffic.
