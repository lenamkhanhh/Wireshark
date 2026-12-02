# Phần 3 — Traceroute: UDP và ICMP Echo

> **Trạng thái:** đã có console WSL và pcapng. Kết quả console được ghi dưới đây; trường packet nào chưa đối chiếu thì để placeholder, không suy diễn.

## Mục tiêu và nguyên lý

Traceroute gửi probe đến cùng đích với TTL tăng dần: TTL=1 để lộ router đầu tiên, TTL=2 để lộ router kế tiếp, v.v. Mỗi router giảm TTL khi chuyển tiếp. Nếu TTL hết trước khi gói đến đích, router thường bỏ gói và gửi ICMP Time Exceeded (type 11). Các probe cùng TTL không nhất thiết đi cùng một đường; cân bằng tải, chính sách firewall và giới hạn ICMP có thể làm kết quả khác nhau.

Hai phép đo trong bài dùng đích `8.8.8.8`: Linux UDP `traceroute -n -p 53 8.8.8.8` và Linux ICMP Echo `sudo traceroute -n -I 8.8.8.8`. `-n` yêu cầu in địa chỉ số, tránh tra DNS tên router. Với kiểu UDP truyền thống, đích thường báo đã đến bằng ICMP Destination Unreachable / Port Unreachable (type 3, code 3), do probe UDP gửi tới cổng cao không có dịch vụ. Với kiểu `-I`, đích thường trả ICMP Echo Reply (type 0). Đây là kỳ vọng giao thức, không phải kết quả đã quan sát của nhóm.

## Thu thập và bằng chứng

Log ghi Linux WSL2, kernel `6.18.33.2-microsoft-standard-WSL2`. Command UDP: `traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8`; ICMP: `traceroute -n -I -w 0.5 -m 20 8.8.8.8`. Cả hai đặt 20 hop tối đa, timeout 0.5 s, 60-byte packets. Capture cần được xác nhận có đúng traffic của hai lần chạy trước khi đóng gói; interface WSL có thể khác interface Windows.

Mở pcapng trong Wireshark, lọc `ip.dst == 8.8.8.8 && udp`, `ip.dst == 8.8.8.8 && icmp`, `icmp.type == 11`, `icmp.type == 3`, `icmp.type == 0`; thêm `ip.ttl == N` để xem probe một hop. Đánh dấu số frame, timestamp, địa chỉ nguồn, TTL, cổng/ICMP ID-sequence và các trường ICMP. Các ICMP error chứa bản trích dẫn của IP header và phần đầu datagram đã gây lỗi; dùng tuple cổng UDP hoặc ICMP identifier/sequence trong phần trích dẫn để ghép đúng probe, không dùng TTL ngoài của gói trả lời làm TTL probe.

`*` trong console chỉ nói rằng chương trình traceroute không nhận được phản hồi phù hợp trước timeout của nó. Nó không chứng minh rằng không có probe đi ra, rằng router không chuyển tiếp gói, hay rằng không có phản hồi muộn. Đối chiếu timestamp trong pcap với timeout/console; nếu pcap không chứa phản hồi thì ghi “không thấy phản hồi trong capture”.

## Experiment 10 — UDP probes

**Kết quả capture:** file `output/traceroute-packets.json` có 188 frames. Sáu probe UDP đầu tiên là frame 1–6; payload UDP 32 bytes (`udp.length` 40 bytes). Lọc payload probe traceroute 32 byte (`A` đến `_`) cho 60 UDP probes; bốn UDP/53 khác trong capture là traffic DNS nền, không tính vào probe count. TTL 1–9 có responder trong console; TTL 10–20 in `* * *`.

| Probe | Frame | TTL | IP nguồn | UDP source port | UDP destination port | UDP payload (bytes) | Phản hồi/frame |
|---:|---:|---:|---|---:|---:|---:|---|
| 1 | 1 | 1 | 172.27.85.97 | 40983 | 53 | 32 | ICMP frame 17, 172.27.80.1 |
| 2 | 2 | 1 | 172.27.85.97 | 56924 | 54 | 32 | ICMP frame 18, 172.27.80.1 |
| 3 | 3 | 1 | 172.27.85.97 | 55663 | 55 | 32 | ICMP frame 16, 172.27.80.1 |
| 4 | 4 | 2 | 172.27.85.97 | 37528 | 56 | 32 | ICMP frame 20, 192.168.1.1 |
| 5 | 5 | 2 | 172.27.85.97 | 38722 | 57 | 32 | ICMP frame 22, 192.168.1.1 |
| 6 | 6 | 2 | 172.27.85.97 | 47711 | 58 | 32 | ICMP frame 21, 192.168.1.1 |

- Host IP nguồn: **172.27.85.97** (`ip.src`). Console in ba probe/TTL. Frame 1–3 là TTL 1; phản hồi đầu tiên frame 16 đến sau khi cả ba probe TTL 1 đã được phát. Ba probe đã gửi trước phản hồi đầu tiên; TTL probe cuối trước phản hồi là 1.
- UDP là giao thức vận chuyển của probe. Capture này cho thấy `-p 53` đặt destination port ban đầu là 53, rồi tăng từng probe (54, 55, ...); source ports là cổng tạm khác nhau. Hành vi quan sát được phù hợp với tùy chọn cổng khởi đầu, không có nghĩa mọi probe đều tới port 53. Đối chiếu bản `man traceroute` cài trên môi trường khác nếu cần tái lập chính xác vì implementation có thể khác.
- Bộ lọc `dns`: frame 1–6 đi đến UDP ports 53–58; frame 2 (port 54) được Wireshark dissect như DNS do port-based decode, nhưng payload là chuỗi byte `A`–`_` dài 32 bytes và các count/flags hiện ra vô nghĩa. Đây không phải truy vấn DNS hợp lệ. Port 53 trên probe đầu cũng không đủ để gọi payload là DNS.

## Experiment 11 — ICMP Time Exceeded, ghép phản hồi và mất phản hồi

**Kết quả thực nghiệm:** hop 1 là `172.27.80.1`; hop 3 là `203.210.144.222` theo console UDP. Pcap cho thấy ICMP type 11/code 0 ở frame 16–18 trích dẫn probe TTL 1; probe frame 3 (UDP 55663→55) khớp reply frame 16. RTT từ timestamps là **0.767 ms** (console tương ứng 0.770 ms). Hop 3 frame/RTT cần đối chiếu quote và timestamp pcap trước khi điền.

| Hop dự kiến trong câu hỏi | Frame phản hồi | IP nguồn phản hồi | ICMP type/code | Frame probe gốc | Trường trích dẫn dùng để ghép | RTT từ timestamp (ms) |
|---:|---:|---|---|---:|---|---:|
| 1 | 16 | 172.27.80.1 | 11/0 | 3 | UDP 55663→55 | 0.767 |
| 3 | 26 | 203.210.144.222 | 11/0 | 7 | UDP quote 33977→59 | 6.286 (console 6.292) |

ICMP Time Exceeded thường là type 11 (code 0 khi TTL hết trên đường truyền). Bên trong có IP header gốc và phần đầu gói gốc: ghép UDP bằng IP nguồn/đích và source/destination port; ghép ICMP Echo bằng địa chỉ và identifier/sequence. Ghi code thực tế, không mặc định. Tính RTT = (timestamp phản hồi − timestamp probe) × 1000 ms. Hai ví dụ trên lệch console lần lượt 0.003 ms và 0.006 ms; mức chênh nhỏ phù hợp với độ chính xác làm tròn của console.

Chọn TTL 10 (`* * *`) trong UDP console; có ba probe TTL 10, lấy số frame bằng filter `ip.dst==8.8.8.8 && udp && ip.ttl==10`. Kiểm tra type 3/11 và quote cho đúng ba tuple. Timeout command là 0.5 s. Dấu sao chỉ cho biết không có phản hồi phù hợp trước timeout của traceroute.

Console UDP có nhiều IP cùng TTL: TTL 4 (`172.17.5.1`, `172.17.5.146`), TTL 5 (`113.171.48.69`, `.93`, `.229`), TTL 7 (`113.171.146.65`, `.143.18`, `.14.250`) và TTL 8 (`113.171.33.31`, `113.171.8.186`). Console ICMP có một responder ở TTL 6 và hai timeout. Để nói probe nào tới router nào, ghép tuple quote trong pcap cho TTL tương ứng; không dựa riêng vào thứ tự console. Đây là dạng kết quả phù hợp với nhánh định tuyến/load balancing khác nhau giữa probes.

## Experiment 12 — ICMP Echo probes

**Kết quả console:** ICMP Echo trace tới `8.8.8.8` ở TTL 13. Log cho thấy hop 1–13 có ít nhất một phản hồi; TTL 6 có một RTT và hai probe timeout. Trong capture, request ID 498, sequence 1–39 là 39 probes của lần trace này; các request cùng ID có sequence 40–50 nằm ngoài số probe của console và không được tính. Echo Request type 8/code 0; TTL IP tăng theo hop.

| Frame | TTL | ICMP type/code | Identifier | Sequence | IP đích | Phản hồi khớp/frame |
|---:|---:|---|---:|---:|---|---|
| 153 | 13 | 8/0 | 498 | 39 | 8.8.8.8 | frame 176, Echo Reply seq 39; RTT 51.116 ms |

Kết thúc theo console: `8.8.8.8` tại TTL 13, RTT 49.585, 49.555, 51.137 ms. Pcap ghép request frame 153 (TTL 13, ID 498, seq 39) với Echo Reply frame 176 (type 0, ID 498, seq 39); timestamp RTT là 51.116 ms, gần số console 51.137 ms. Số hop tới đích theo output là 13.

Trên Windows, `tracert` tương ứng gần với trace dùng ICMP Echo Request, không phải Linux UDP `traceroute -p 53`. `tracert` không cung cấp cùng phép thử UDP với lựa chọn cổng đích `-p`; cần Linux/WSL hoặc công cụ hỗ trợ UDP để tái hiện Step 1. Thực nghiệm này chạy cả hai lệnh trong WSL2, không dùng `tracert`.

## Experiment 13 — So sánh hai phương thức

**Bảng từ console WSL và flow đã lọc.** UDP trace in 20 dòng TTL; ICMP dừng khi tới đích TTL 13. Có 60 UDP probes traceroute nhận diện bằng payload 32 byte `A..._`, tách khỏi bốn gói DNS nền. Có 39 ICMP probes thuộc lần chạy này (ID 498, seq 1–39), tách khỏi seq 40–50 ngoài console. Tổng capture là 188 frame.

| Chỉ số | UDP `traceroute -n -p 53` | ICMP `traceroute -n -I` |
|---|---|---|
| OS / command | WSL2; `traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8` | WSL2; `traceroute -n -I -w 0.5 -m 20 8.8.8.8` |
| Số hop/dòng hiển thị | 20 | 13 |
| Hop cuối có phản hồi | 9 (`113.171.37.71`) | 13 (`8.8.8.8`) |
| Số probe timeout (`*`) | 34 (12 dòng TTL có sao) | 2 (một dòng TTL có sao) |
| Tổng probe traceroute sau khi lọc flow | 60 (payload 32B A..._) | 39 (ID 498, sequence 1–39) |
| Phản hồi kết thúc quan sát được | Không tới/không nhận phản hồi đích trong console; dừng max TTL | Echo trace in đích tại TTL 13; xác minh ICMP type 0 trong pcap |
| Console cho thấy đích `8.8.8.8` trả lời? | Không | Có, TTL 13 |

UDP trace không nhận được phản hồi từ đích trong console; hop cuối trả lời là 9. Kỳ vọng nếu UDP đến host nhưng cổng không có dịch vụ là ICMP Destination Unreachable / Port Unreachable; phải đối chiếu quote type 3/code 3 trước khi kết luận probe có đến đích hay không. Sáu probe đầu có destination ports 53–58, payload 32 byte `A...` (frame 1–6), nên không phải DNS query dù Wireshark có thể dissect theo port. Bốn gói UDP DNS nền được loại khỏi 60-probe traceroute flow bằng payload. UDP/53 gần với DNS/UDP hơn khi đo tuyến; ICMP Echo kiểm tra khả năng phản hồi Echo. Firewall/router có thể lọc hoặc rate-limit hai loại khác nhau.

## Danh sách bằng chứng cần chèn trước khi nộp

1. Hai console output đầy đủ, OS/phiên bản và command nguyên văn.
2. `traceroute.pcapng` chứa cả hai lần chạy; ghi số packet và xác nhận timestamp/interface.
3. Ảnh Wireshark có đánh dấu TTL, IP nguồn/đích, UDP ports/payload length, ICMP type/code, quote gốc và timestamps của cặp tính RTT.
4. Ảnh filter chứng minh trường hợp `*` có/không có phản hồi ICMP liên quan; ảnh multipath nếu có.
5. Bảng Experiment 10 và 13 hoàn thành từ chính capture này; kiểm tra mọi frame number khớp pcapng sẽ đóng gói.
