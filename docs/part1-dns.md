# Phần 1 — Phân tích DNS qua UDP và TCP

## Phạm vi và cách đọc số liệu

Capture `Package/dns_udp_tcp.pcapng` hiện ghép hai lần chạy độc lập. Frames **1–46** là capture legacy ban đầu; phần phân tích chính của thí nghiệm 1–5 phía sau và các frame 1–46 được tham chiếu chỉ thuộc lần chạy này. Frames **47–100** là 54 frame DNS đã lọc từ lần chạy xác minh ngày 08-12-2026; capture unfiltered gốc của lần này có 80 frame. Thời gian trong bảng của lần xác minh được tính tương đối từ frame 47. Không cộng thời gian của hai lần chạy với nhau. Ở capture legacy, console báo timeout cho `set vc` dù capture có response TCP; ở lần xác minh, console và capture đều ghi nhận TCP thành công.

DNS dùng Transaction ID 16 bit cùng chiều trao đổi và hai đầu IP/cổng để ghép câu trả lời với truy vấn. Header có bốn bộ đếm QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT cho Question, Answer, Authority, Additional. QNAME được mã hóa theo nhãn có byte độ dài; truy vấn tên gốc `.` chỉ có nhãn rỗng `00`. Trường TTL của resource record (RR) là thời gian tính bằng giây mà resolver có thể lưu bản ghi vào cache. Cổng dịch vụ DNS là 53; client dùng cổng nguồn tạm thời. UDP không cần bắt tay. TCP dùng luồng byte nên mỗi DNS message được mở đầu bằng độ dài 2 byte.

## Experiment 1 — DNS message qua UDP (Step 2)

Truy vấn và phản hồi là frame **3** và **4**, giao thức UDP. Client `172.27.85.97:44185` gửi tới DNS resolver `8.8.8.8:53`; phản hồi đi ngược lại. Cổng 53 là cổng dịch vụ của máy chủ; cổng 44185 là cổng tạm thời của client để phân biệt socket/trao đổi. Frame 1 có một gói UDP/DNS-like không liên quan, frame 2 là ICMP; không gói nào là bắt tay hay thiết lập kết nối. UDP không có bước thiết lập kết nối.

Frame 3 có Transaction ID `0x92ee`, Flags `0x0100` (QR=0, Opcode=0, TC=0, RD=1), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0. QDCOUNT cho biết có một câu hỏi; ba bộ đếm còn lại cho biết truy vấn chưa có bản ghi trả lời, ủy quyền hay bổ sung. Client ghép frame 4 nhờ ID `0x92ee` và cặp endpoint đảo chiều. Question là QNAME `tuoitre.vn`, QTYPE A (1), QCLASS IN (1). Trên dây, QNAME là `07 74 75 6f 69 74 72 65 02 76 6e 00`: nhãn `tuoitre` dài 7 byte, nhãn `vn` dài 2 byte, kết thúc bằng nhãn gốc rỗng.

Frame 4 có QR=1 (response), Opcode=0 (standard query), AA=0 (không tự khẳng định là authoritative), TC=0 (không bị cắt), RD=1 (client đã yêu cầu recursion), RA=1 (resolver báo có hỗ trợ recursion), RCODE=0 (NoError). Resolver trả ba RR A/IN; mỗi RR có TTL 300 giây và RDLENGTH 4 byte:

| Name | Type | Class | TTL (s) | Data |
|---|---|---|---:|---|
| tuoitre.vn | A | IN | 300 | 14.225.199.147 |
| tuoitre.vn | A | IN | 300 | 123.30.151.125 |
| tuoitre.vn | A | IN | 300 | 14.225.10.24 |

UDP length của truy vấn/phản hồi lần lượt là **36/84 byte**; frame 3→4 mất **61.516264 ms**. DNS body phản hồi là 76 byte, nhỏ hơn giới hạn UDP truyền thống 512 byte. Ảnh: [header và flags của truy vấn UDP](../evidence/dns-udp-query-header.png), [header, flags và endpoint UDP](../evidence/dns-udp-flags.png), [các trường RR và TTL](../evidence/dns-udp-record.png), [QNAME trên dây trong truy vấn DNS](../evidence/dns-question-encoding.png). Ảnh encoding hiện có hiển thị frame 10; chuỗi byte cũng áp dụng cho QNAME trong frame 3.

## Experiment 2 — Buộc DNS qua TCP (Step 3)

Trong TCP stream 0, bắt tay là SYN/SYN-ACK/ACK ở frames **7/8/9**. Truy vấn A là frame **10**, phản hồi là frame **12**. Client gửi FIN trước ở frame **15**; server FIN ở frame 16 và client ACK ở frame 17. Hai endpoint là `172.27.85.97:33827` và `8.8.8.8:53`; server vẫn dùng cổng 53 như DNS qua UDP.

Hai byte Length của DNS/TCP query và response lần lượt biểu diễn **28** (`0x001c`) và **76** (`0x004c`) byte DNS. TCP payload của chúng là 30 và 78 byte vì có thêm prefix 2 byte. Prefix cho phép bên nhận tách message trên một luồng TCP; UDP datagram vốn đã có ranh giới message. DNS A response có ID `0x1d2e`, các flag tương ứng như UDP và cùng ba A record/TTL 300, chỉ khác thứ tự record. Vì vậy nội dung ứng dụng vẫn là DNS; bắt tay, framing và đóng kết nối thuộc vận chuyển. Capture còn có trao đổi AAAA qua TCP ở frames 20/22: response có một SOA trong Authority, TTL 1026, và không có AAAA answer.

Console lại ghi `communications error to 8.8.8.8#53: timed out` và `no servers could be reached`, trái với phản hồi thành công trong frames 12 và 22. Đây là sai khác giữa hai artifact; không nên xóa bỏ một phía để ép chúng khớp nhau. Ảnh: [TCP handshake, DNS trao đổi và đóng kết nối](../evidence/dns-tcp-session.png), [Length 28 của query](../evidence/dns-tcp-length28.png), [Question và encoding](../evidence/dns-question-encoding.png), [Length 76 của response](../evidence/dns-tcp-response76.png).

## Experiment 3 — So sánh UDP và TCP (Steps 2–3)

`nslookup` phát sinh hai câu hỏi A và AAAA mỗi bước. Bảng tách tổng các frame DNS khỏi toàn bộ frame TCP của Step 3. Tổng TCP đầy đủ gồm mọi frame TCP 7–27, **loại frame UDP 25** (truy vấn NS gốc của Step 4 xen giữa). Wire bytes là tổng `frame.len`; header bytes là tổng IP header cộng UDP/TCP header trên cùng các frame. Thời gian A+AAAA là từ truy vấn đầu tiên tới câu trả lời cuối; với TCP đầy đủ, thời gian bổ sung bên dưới đo từ SYN đầu tiên tới DNS response cuối.

| Số liệu | Step 2: DNS/UDP frames 3–6 | Step 3: chỉ DNS/TCP frames 10,12,20,22 | Step 3: mọi frame TCP 7–27, bỏ UDP 25 |
|---|---:|---:|---:|
| Số frame | 4 | 4 | 20 |
| Tổng frame bytes trên dây | 393 | 497 | 1,585 |
| IP + UDP/TCP header bytes | 112 | 208 | 1,072 |
| A query → A response | 61.516264 ms | 52.879895 ms | SYN frame 7 → A response frame 12: 105.107730 ms |
| A query đầu → AAAA response cuối | 114.190239 ms | 153.673157 ms | SYN frame 7 → response cuối frame 22: 205.900992 ms |

Nếu chỉ tính các DNS frame, TCP tốn thêm **104 byte trên dây** và **96 byte header** cho hai trao đổi; nếu tính cả TCP handshake/teardown, tổng là 20 frame, 1,585 byte và 1,072 byte header. Theo chi phí frame/byte, UDP rẻ hơn ở capture này. A query RTT của TCP (52.879895 ms) không tính handshake; để đo từ khi TCP bắt đầu, dùng SYN frame 7→response frame 12 là 105.107730 ms. Bảng cũng cho thấy các khoảng thời gian khác nhau tùy mốc đo. Console Step 2 in ba địa chỉ A; console Step 3 báo timeout, trong khi capture có response TCP. Do sai khác artifact, không thể kết luận người dùng chắc chắn thấy cùng output; về giao thức, DNS application message vẫn tách biệt với cơ chế vận chuyển. Ảnh: [UDP header/flags](../evidence/dns-udp-flags.png), [TCP session](../evidence/dns-tcp-session.png).

## Experiment 4 — UDP truncation và tự chuyển TCP (Steps 4–5)

Ở Step 4, truy vấn NS cho tên gốc `.` xuất hiện ở frame **25**. QNAME của root là nhãn rỗng duy nhất, mã hóa một byte `00`; `a.root-servers.net` được truy vấn kiểu A ở frame 28 và phản hồi frame 29 trả về **198.41.0.4**, TTL 259190. Ảnh: [truy vấn root, tìm a.root-servers.net và địa chỉ trả về](../evidence/dns-root-discovery.png).

Step 5, lần thử đầu tới root `198.41.0.4:53`:

| Sự kiện | Frame | Thời gian tương đối (s) |
|---|---:|---:|
| UDP query A | 30 | 2.428284535 |
| UDP response, TC=1 | 31 | 2.695132356 |
| TCP SYN | 32 | 2.696356945 |
| TCP SYN-ACK | 33 | 2.965585183 |
| TCP ACK | 34 | 2.965684026 |
| TCP DNS query A | 35 | 2.965793428 |
| TCP DNS response | 36 | 3.234483133 |
| TCP close (client FIN; server FIN/ACK) | 38, 42–43 | 3.234973685–3.502428741 |

UDP response frame 31 có TC=1, AA=0, RA=0, RCODE=0, UDP length **500**, section counts Answer/Authority/Additional **0/8/15**. TCP response frame 36 có TC=0, AA=0, RA=0, RCODE=0; DNS message length **520** (prefix `0x0208`; TCP payload 522 byte), counts **0/8/16**. UDP query→reply là 266.847821 ms; TCP query→reply là 268.689705 ms. Ảnh: [TC và section counts frame 31](../evidence/dns-31-truncated.png), [chuỗi fallback frame 30–38](../evidence/dns-root-fallback-sequence.png), [referral đầy đủ frame 36](../evidence/dns-root-referral.png).

RD=1 trong truy vấn client ở cả Step 2 và Step 5: client yêu cầu recursion. 8.8.8.8 trả lời Step 2 với RA=1 và các A record cần tìm. Root trả lời Step 5 với RA=0, không thực hiện recursion, mà giới thiệu zone `vn`; đó là hướng giải lặp (iterative/referral). Step 3 dùng TCP do người dùng đặt `set vc`; Step 5, client `nslookup` tự retry sau khi nhận TC=1. So sánh thời gian cần cẩn trọng: fallback từ UDP query frame 30 tới TCP answer frame 36 mất **806.198598 ms**. Với Step 3, thời gian đồng mốc từ SYN frame 7 đến A response frame 12 là **105.107730 ms**, nên fallback dài hơn **701.090868 ms** trong quan sát này. Đây là so sánh giữa hai server khác nhau (root `198.41.0.4` và resolver `8.8.8.8`), không phải phép đo kiểm soát cùng endpoint; A-query RTT TCP Step 3 riêng là 52.879895 ms.

Console debug lặp lại truy vấn: UDP frames 39/40 có TC=1; TCP handshake frames 41/44/45 và query frame 46 có trong capture, nhưng capture kết thúc trước response thứ hai. Chỉ fallback đầu tiên (30→36) có đủ response để tính thời gian. Root server không được giả định luôn trả TC hoặc luôn gây fallback; kết luận ở đây chỉ áp dụng cho hai phản hồi quan sát được.

## Experiment 5 — Lý do referral bị cắt và bảo mật DNS (`set debug`)

`nslookup` in `Can't find tuoitre.vn: No answer` vì response của root không có Answer RR cho A của `tuoitre.vn`; response vẫn có thông tin referral có ích trong Authority và Additional. Frame 36 và debug console cho Answer/Authority/Additional **0/8/16** (UDP frame 31 bị cắt nên chỉ giải mã được **0/8/15**). Authority chỉ tới zone `vn` qua tám NS record: `c.dns-servers.vn`, `a.dns-servers.vn`, `e.dns-servers.vn`, `g.dns-servers.vn`, `b.dns-servers.vn`, `d.dns-servers.vn`, `f.dns-servers.vn`, `h.dns-servers.vn`. NS chỉ ra máy chủ tên có thẩm quyền cho zone; Additional có các bản ghi A (địa chỉ IPv4) và AAAA (IPv6) làm glue, giúp resolver liên hệ các nameserver được giới thiệu mà không phải tra cứu địa chỉ của chúng trước.

Referral đầy đủ qua TCP có DNS message 520 byte, vượt giới hạn UDP DNS truyền thống 512 byte. Truncated response có UDP length 500 (DNS body 492 byte) và TC=1, thiếu một Additional RR so với TCP response; không nên nói rằng chính datagram UDP 500 byte vượt 512. Ngược lại, response của 8.8.8.8 ở Step 2 chỉ có UDP length 84 byte (DNS body 76 byte), ba A record, không có Authority/Additional, nên nhỏ hơn 512 byte. Ảnh referral đầy đủ: [frame 36, length và section counts](../evidence/dns-root-referral.png); ảnh truncation: [frame 31](../evidence/dns-31-truncated.png).

Wireshark đọc được nội dung DNS trên cả UDP và TCP vì hai giao thức đều không mã hóa DNS. DNS over TCP không riêng tư hơn UDP. DNS over TLS thường dùng TCP/853; DNS over HTTPS dùng HTTPS, thường TCP/443. Hai cách này mã hóa nội dung DNS khi truyền, nhưng địa chỉ endpoint, thời điểm và lượng traffic vẫn có thể lộ.

## Lần chạy xác minh — lặp lại UDP, TCP và hai lần fallback (frames 47–100)

Phiên mới dùng `set timeout=3`, `set retry=2`, server `8.8.8.8`, rồi thực hiện lại truy vấn A/AAAA qua UDP và TCP; tiếp theo truy vấn NS cho `.` và A cho `a.root-servers.net`, chuyển sang `198.41.0.4`, rồi truy vấn `tuoitre.vn` hai lần, lần thứ hai bật `set debug`. Transcript đầy đủ ở `logs/verified-dns-20261208/nslookup-session.txt`. Frame IDs dưới đây là số toàn cục sau khi ghép với 46 frame legacy.

| Trao đổi | Frames toàn cục | ID | Kết quả đo được |
|---|---:|---|---|
| UDP A qua 8.8.8.8 | 47–48 | `0x6de3` | UDP length 36/84; ba A record, TTL 300 s; RTT 136.952 ms |
| UDP AAAA qua 8.8.8.8 | 49–50 | `0x01d4` | UDP length 36/101; Answer/Authority/Additional 0/1/0, SOA TTL 343 s; RTT 95.963 ms |
| TCP A qua 8.8.8.8 | handshake 51–53; query/response 54/57 | `0xfafd`, stream 4 | Cổng client 37684 → 53; DNS Length 28/76; ba A record TTL 300 s; RTT 46.830 ms |
| TCP AAAA qua 8.8.8.8 | handshake 59/63/64; query/response 65/68 | `0xf0a0`, stream 5 | Cổng client 37686 → 53; DNS Length 28/93; Answer/Authority/Additional 0/1/0, SOA TTL 476 s; RTT 104.515 ms |
| Tra cứu NS `.` rồi A `a.root-servers.net` | 71/74; 75/76 | `0x78fb`; `0x56fb` | Frame 74 trả 13 NS answer; frame 76 trả `198.41.0.4`, TTL 259181 s |
| Fallback root lần 1 | UDP 77/78; TCP handshake 79–81; DNS 82/83 | `0x8d8f`, stream 6 | UDP query→response 151.184 ms; TCP query→response 112.977 ms; từ UDP query đến TCP response 408.853 ms |
| Fallback root lần 2 (`set debug`) | UDP 89/90; TCP handshake 91–93; DNS 94/95 | `0x97ad`, stream 7 | UDP query→response 250.389 ms; TCP query→response 101.523 ms; từ UDP query đến TCP response 491.526 ms |

Ở cả hai lần hỏi root, UDP response đặt **TC=1, AA=0, RA=0**, UDP length 500, Answer/Authority/Additional **0/8/15**; TCP response có **TC=0, AA=0, RA=0**, DNS message 520 byte (TCP payload 522 byte gồm prefix), counts **0/8/16**. Như vậy capture xác nhận cả hai UDP response đều dẫn tới TCP retry và cả hai TCP referral đều được nhận. `nslookup` vẫn in `No answer` vì referral không chứa A answer cho `tuoitre.vn`; đây là response DNS hợp lệ mang referral, không phải thiếu TCP response.

Lần xác minh đối chiếu được timeout discrepancy của run legacy: transcript lần mới hiện rõ `Truncated, retrying in TCP mode` và console debug nhận đủ referral ở cả hai lượt; các frame 83 và 95 xác nhận TCP responses tương ứng. Các frame 47–100 là DNS-only subset của raw capture 80 frame, nên chỉ thể hiện các gói khớp hai endpoint DNS đã chọn.

## Giới hạn quan sát của lần chạy legacy

Trong frames 1–46, capture legacy chứa response TCP đầu tiên từ root nhưng chỉ tới TCP query frame 46 ở retry debug thứ hai; không có response thứ hai trong lần chạy đó. Console legacy báo timeout cho `set vc`, trong khi frames 12/22 cho thấy TCP responses. Lần xác minh frames 47–100 là phép đo khác và không thay đổi lịch sử đó. Transcript legacy nằm tại `logs/nslookup-console.txt`.
