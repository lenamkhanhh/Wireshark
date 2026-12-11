# Phần 3 — Traceroute: UDP và ICMP Echo

> **Trạng thái:** kết quả dưới đây dựa trên console WSL và capture đã lưu. Số liệu được gắn với frame number và giới hạn của chính lần đo.

## Mục tiêu và nguyên lý

Traceroute gửi probe đến cùng đích với TTL tăng dần: TTL=1 để lộ router đầu tiên, TTL=2 để lộ router kế tiếp, v.v. Mỗi router giảm TTL khi chuyển tiếp. Nếu TTL hết trước khi gói đến đích, router thường bỏ gói và gửi ICMP Time Exceeded (type 11). Các probe cùng TTL không nhất thiết đi cùng một đường; cân bằng tải, chính sách firewall và giới hạn ICMP có thể làm kết quả khác nhau.

Hai phép đo trong bài dùng đích `8.8.8.8`, chạy đúng hai lệnh ghi trong log: UDP `traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8` và ICMP Echo `traceroute -n -I -w 0.5 -m 20 8.8.8.8`. `-n` in địa chỉ số, tránh truy vấn PTR như ghi chú của đề. `-w 0.5` (chờ 0.5 s mỗi probe) và `-m 20` (tối đa 20 hop) chỉ rút ngắn thời gian chạy so với lệnh mẫu `traceroute -p 53 8.8.8.8` / `sudo traceroute -I 8.8.8.8`; ICMP tới đích ở TTL 13 nên giới hạn 20 hop không cắt mất hop nào. Lệnh `-I` chạy trong shell WSL với quyền root, vì vậy không có tiền tố `sudo`. Với kiểu UDP truyền thống, đích thường báo đã đến bằng ICMP Destination Unreachable / Port Unreachable (type 3, code 3), do probe UDP gửi tới cổng cao không có dịch vụ. Với kiểu `-I`, đích thường trả ICMP Echo Reply (type 0). Đây là kỳ vọng giao thức, không phải kết quả đã quan sát của nhóm.

## Thu thập và bằng chứng

Log ghi Linux WSL2, kernel `6.18.33.2-microsoft-standard-WSL2`. Command UDP: `traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8`; ICMP: `traceroute -n -I -w 0.5 -m 20 8.8.8.8`. Cả hai đặt 20 hop tối đa, timeout 0.5 s, 60-byte packets. Capture trên WSL ghi traffic đi/đến interface WSL; route/interface có thể khác máy Windows. Lần thu `dumpcap` gốc có 252 frame (log `trace-capture.txt` ở Phụ lục A) vì cùng lúc còn có một phiên nslookup cũ và lưu lượng nền. `Package/traceroute.pcapng` giữ lại 188 frame của hai trace, đánh số 1–188; 64 frame đã loại gồm 36 frame DNS/TCP của phiên nslookup cũ (tới 8.8.8.8 và 198.41.0.4, đã được thay bằng phiên DNS ở Phần 1), 24 frame NTP và 4 frame ARP. Byte và timestamp của các frame còn lại giữ nguyên; bốn truy vấn DNS nền xen giữa hai trace (frames 51, 70, 71, 188) được giữ để không làm gián đoạn chuỗi gói.

Mở pcapng trong Wireshark, lọc `ip.dst == 8.8.8.8 && udp`, `ip.dst == 8.8.8.8 && icmp`, `icmp.type == 11`, `icmp.type == 3`, `icmp.type == 0`; thêm `ip.ttl == N` để xem probe một hop. Đánh dấu số frame, timestamp, địa chỉ nguồn, TTL, cổng/ICMP ID-sequence và các trường ICMP. Các ICMP error chứa bản trích dẫn của IP header và phần đầu datagram đã gây lỗi; dùng tuple cổng UDP hoặc ICMP identifier/sequence trong phần trích dẫn để ghép đúng probe, không dùng TTL ngoài của gói trả lời làm TTL probe.

`*` trong console chỉ nói rằng chương trình traceroute không nhận được phản hồi phù hợp trước timeout của nó. Nó không chứng minh rằng không có probe đi ra, rằng router không chuyển tiếp gói, hay rằng không có phản hồi muộn. Đối chiếu timestamp trong pcap với timeout/console; nếu pcap không chứa phản hồi thì ghi “không thấy phản hồi trong capture”.

## Experiment 10 — UDP probes

**Câu 10.1 — Sáu probe đầu, cổng và đối chiếu manpage.**

**Kết quả capture:** file `output/traceroute-packets.json` có 188 frames. Sáu probe UDP đầu tiên là frame 1–6; payload UDP 32 bytes (`udp.length` 40 bytes). Lọc payload probe traceroute 32 byte (`0x40–0x5f`) cho 60 UDP probes; bốn UDP/53 khác trong capture là traffic DNS nền, không tính vào probe count. TTL 1–9 có responder trong console; TTL 10–20 in `* * *`.

| Probe | Frame | TTL | IP nguồn | UDP source port | UDP destination port | UDP payload (bytes) | Phản hồi/frame |
|---:|---:|---:|---|---:|---:|---:|---|
| 1 | 1 | 1 | 172.27.85.97 | 40983 | 53 | 32 | ICMP frame 17, 172.27.80.1 |
| 2 | 2 | 1 | 172.27.85.97 | 56924 | 54 | 32 | ICMP frame 18, 172.27.80.1 |
| 3 | 3 | 1 | 172.27.85.97 | 55663 | 55 | 32 | ICMP frame 16, 172.27.80.1 |
| 4 | 4 | 2 | 172.27.85.97 | 37528 | 56 | 32 | ICMP frame 20, 192.168.1.1 |
| 5 | 5 | 2 | 172.27.85.97 | 38722 | 57 | 32 | ICMP frame 22, 192.168.1.1 |
| 6 | 6 | 2 | 172.27.85.97 | 47711 | 58 | 32 | ICMP frame 21, 192.168.1.1 |

UDP là giao thức vận chuyển của probe. WSL `man traceroute` mô tả `-p port` là destination-port base cho UDP, được tăng lên sau mỗi probe. Capture ghi dải destination port 53–112, khớp mô tả; source port là cổng tạm khác nhau. Nghĩa là `-p 53` không gửi mọi probe tới port 53.

**Câu 10.2 — IP nguồn, số probe và TTL trước reply đầu tiên.**

Host IP nguồn là **172.27.85.97** (`ip.src`). Console in ba probe/TTL. Phản hồi đầu tiên frame 16 đến sau khi probes frames 1–15 đã được phát: tổng cộng 15 probes; probe cuối trước reply có TTL 5. Timestamps: frame 1 lúc 10:02:57.441787Z, frame 16 lúc 10:02:57.442718Z.

**Câu 10.3 — Các probe được giải mã thành DNS.**

Với bộ lọc `dns`, frame 1 (UDP destination 53) bị dissect thành DNS nhưng malformed; payload traceroute là 32 byte `0x40–0x5f`, không phải DNS query. Frame 2 (destination 54) không được dissect là DNS. Frames 51, 70, 71 và 188 là DNS queries thật trong capture, loại khỏi probe count.

## Experiment 11 — ICMP Time Exceeded, ghép phản hồi và mất phản hồi

**Câu 11.1 — Nguồn phản hồi, type/code và phần probe được sao chép.**

Hop 1 là `172.27.80.1`; hop 3 là `203.210.144.222` theo console UDP. Pcap cho thấy ICMP type 11/code 0 ở frames 16–18 trích dẫn các probe TTL 1; frame 26 là phản hồi type 11/code 0 từ hop 3. Bên trong ICMP error có IP header gốc và phần đầu datagram đã gây lỗi: dùng IP nguồn/đích và source/destination port để ghép UDP; dùng địa chỉ cùng identifier/sequence để ghép ICMP Echo.

**Câu 11.2 — Ghép probe/reply và đối chiếu RTT.**

Probe frame 3 (UDP 55663→55) khớp reply frame 16; probe frame 7 (UDP 33977→59) khớp reply frame 26. Tính RTT = (timestamp phản hồi − timestamp probe) × 1000 ms:

| Hop dự kiến trong câu hỏi | Frame phản hồi | IP nguồn phản hồi | ICMP type/code | Frame probe gốc | Trường trích dẫn dùng để ghép | RTT từ timestamp (ms) |
|---:|---:|---|---|---:|---|---:|
| 1 | 16 | 172.27.80.1 | 11/0 | 3 | UDP 55663→55 | 0.767 |
| 3 | 26 | 203.210.144.222 | 11/0 | 7 | UDP quote 33977→59 | 6.286 (console 6.292) |

RTT tính trước khi làm tròn lần lượt là **0.766838 ms** và **6.285795 ms**; console in **0.770 ms** và **6.292 ms**. Chênh lệch tương ứng là **0.003162 ms** và **0.006205 ms**. Console có ba chữ số thập phân theo ms, nên riêng làm tròn chỉ gây sai số tối đa 0.0005 ms; nó không giải thích toàn bộ hai chênh lệch này. Khác biệt điểm đo hoặc thời điểm ghi timestamp giữa chương trình và capture có thể góp phần, nhưng dữ liệu hiện có chưa định lượng riêng được các thành phần đó. Các tuple trích dẫn vẫn ghép đúng probe/reply; bảng hiển thị RTT capture đã làm tròn đến ba chữ số thập phân.

**Câu 11.3 — Hop có dấu sao và bằng chứng thiếu phản hồi.**

Chọn TTL 10 (`* * *`) trong UDP console. Bộ lọc `ip.ttl == 10 && udp` cho đúng ba probe frames **45–47**, tuples **41237→80, 49098→81, 34328→82** (bỏ `&& udp` thì còn thêm ba Echo Request TTL 10 của trace ICMP, frames 132–134). `icmp.type == 3` trả về 0/188 gói, nên capture không có Destination Unreachable nào; `icmp.type == 11 && udp.dstport in {80,81,82}` cũng trả về 0 gói, tức không có Time Exceeded nào trích dẫn ba tuple này. Vì vậy capture không thấy response cho ba probes TTL 10. Timeout command là 0.5 s. Dấu sao chỉ cho biết không có phản hồi phù hợp trước timeout.

**Câu 11.4 — Nhiều responder cùng TTL.**

Console UDP có nhiều IP cùng TTL. Ghép TTL 4 theo cổng trong quote: probe frame 10 (53445→62) nhận reply frame 34 từ `172.17.5.1`; probe frame 11 (46715→63) nhận frame 29 từ `172.17.5.146`; probe frame 12 (44233→64) nhận frame 30 cũng từ `172.17.5.146`. TTL 5 replies frames 31–33 đến từ `113.171.48.229`, `.93`, `.69`. TTL 7 probes frames 25, 35, 36 (ports 71–73) khớp replies frames 38 (`113.171.146.65`), 39 (`113.171.143.18`) và 58 (`113.171.14.250`). TTL 8 probes frames 37, 40, 41 (ports 74–76) khớp replies frames 62 và 68 (`113.171.33.31`) và frame 53 (`113.171.8.186`). Cùng TTL có responder khác nhau, phù hợp với load balancing. TTL chỉ giới hạn số hop; ECMP/bộ cân bằng tải có thể chọn nhánh theo tuple luồng. Các cổng UDP thay đổi ở đây có thể làm probe đi qua các nhánh khác nhau, nhưng capture không chứng minh thuật toán của router cụ thể.

## Experiment 12 — ICMP Echo probes

**Câu 12.1 — Type/code và trường thay đổi giữa các probe.**

**Kết quả console và capture:** ICMP Echo Request có type 8/code 0. Ở các probes đầu đến hop cuối được in, TTL tăng và sequence tăng trong khi identifier giữ nguyên là 498. Frame 90 là TTL 1/sequence 1; frame 153 là TTL 13/sequence 39. Console in tới đích ở TTL 13; TTL 6 có một RTT và hai timeout.

**Câu 12.2 — Phản hồi kết thúc và số hop.**

| Frame | TTL | ICMP type/code | Identifier | Sequence | IP đích | Phản hồi khớp/frame |
|---:|---:|---|---:|---:|---|---|
| 90 | 1 | 8/0 | 498 | 1 | 8.8.8.8 | frame 106, Time Exceeded from 172.27.80.1 (quoted ID/seq match) |
| 153 | 13 | 8/0 | 498 | 39 | 8.8.8.8 | frame 176, Echo Reply seq 39; RTT 51.116 ms |
| 154 | 14 | 8/0 | 498 | 40 | 8.8.8.8 | frame 177, Echo Reply seq 40 |

Kết thúc theo console: `8.8.8.8` ở hop thứ 13 (TTL 13), với RTT 49.585, 49.555, 51.137 ms; đây là 13 hop tính cả đích, không phải 13 router trung gian. Pcap ghép request frame 153 (TTL 13, ID 498, seq 39) với Echo Reply frame 176 (type 0, ID 498, seq 39); timestamp RTT là 51.116 ms, gần số console 51.137 ms. Capture còn có probes ID 498, seq 40–50 ở TTL 14–17 (frames 154–175) và Echo Replies từ 8.8.8.8 (frames 177–187). Chúng đã xuất hiện trên đường truyền trước khi nhận Echo Reply seq 39; đây phù hợp với ghi chú trong WSL `man traceroute` rằng mặc định nhiều probes được gửi đồng thời (`-N` mặc định 16). Capture xác nhận các gói này có mặt nhưng không cho biết chính xác lịch nội bộ của chương trình. Vì vậy 39 là probes ở TTL 1–13 được biểu diễn trong console, còn tổng số ICMP probes quan sát được trong flow là **50**.

**Câu 12.3 — So sánh với tracert của Windows.**

Trên Windows, `tracert` tương ứng gần với trace dùng ICMP Echo Request, không phải Linux UDP `traceroute -p 53`. `tracert` không cung cấp cùng phép thử UDP với lựa chọn cổng đích `-p`; cần Linux/WSL hoặc công cụ hỗ trợ UDP để tái hiện Step 1. Thực nghiệm này chạy cả hai lệnh trong WSL2, không dùng `tracert`.

## Experiment 13 — So sánh hai phương thức

**Câu 13.1 — Bảng đối chiếu hai phép đo.**

Bảng dùng console WSL và flow đã lọc trong capture 188 frame: UDP có 60 probe theo payload 32 byte `0x40–0x5f`, tách khỏi bốn gói DNS nền; ICMP có 50 Echo Request ID 498, seq 1–50. Cách phân biệt 39 vị trí probe được in đến TTL 13 với 11 probe đã phát thêm được giải thích ở Câu 12.2.

| Chỉ số | UDP `traceroute -n -p 53` | ICMP `traceroute -n -I` |
|---|---|---|
| OS / command | WSL2; `traceroute -n -p 53 -w 0.5 -m 20 8.8.8.8` | WSL2; `traceroute -n -I -w 0.5 -m 20 8.8.8.8` |
| Số hop/dòng hiển thị | 20 | 13 |
| Hop cuối có phản hồi | 9 (`113.171.37.71`) | 13 (`8.8.8.8`) |
| Số dòng có `*` (tổng probe timeout) | 12 dòng (34 probe timeout) | 1 dòng (2 probe timeout) |
| Tổng probe traceroute sau khi lọc flow | 60 (payload 32B 0x40–0x5f) | 50 (ID 498, sequence 1–50; trong đó 11 probes TTL14–17 đã gửi trước reply cuối được nhận) |
| Phản hồi kết thúc quan sát được | Không có phản hồi đích trong console/capture; dừng max TTL | Console in đích tại TTL 13; capture có Echo Replies ID/seq khớp đến sequence 50 |
| Console cho thấy đích `8.8.8.8` trả lời? | Không | Có, TTL 13 |

**Câu 13.2 — UDP có tới đích và dịch vụ DNS không?**

UDP trace không nhận được phản hồi từ đích trong console; hop cuối trả lời là 9. Capture không có ICMP Destination Unreachable type 3; với ba probe TTL 10 frames 45–47 cũng không có ICMP type 11 quote khớp, nên bằng chứng hiện có không cho thấy phản hồi của đích cho UDP trace. Điều này không chứng minh các probes không tới được mạng đích. Sáu probe đầu có destination ports 53–58, payload 32 byte `0x40–0x5f` (frame 1–6), nên không phải DNS query dù Wireshark dissect nhầm frame 1 theo port. Bốn gói UDP DNS nền được loại khỏi 60-probe traceroute flow bằng payload.

Chỉ probe đầu tiên (frame 1) dùng cổng đích UDP/53; probe này nhận Time Exceeded từ hop 1 (reply frame 17), nên không phải bằng chứng rằng dịch vụ DNS của 8.8.8.8 đã nhận nó. Các probe sau tăng cổng đích từ 54 đến 112. Vì vậy không có probe nào trong lần trace này được chứng minh đã tới dịch vụ DNS đích.

**Câu 13.3 — Chính sách mạng và lựa chọn phương thức.**

UDP/53 gần với DNS/UDP hơn khi đo tuyến; ICMP Echo kiểm tra khả năng phản hồi Echo. ACL/firewall và rate limit có thể áp dụng khác nhau theo ICMP type/code hoặc theo giao thức, cổng đích và ứng dụng UDP: chẳng hạn, có mạng lọc hoặc giới hạn Echo Request nhưng vẫn cho phép một số lưu lượng UDP, hoặc ngược lại.

Với mục tiêu quan sát đường đi tới `8.8.8.8` trong lần đo này, nên chọn ICMP Echo: capture nhận Echo Reply từ đích ở TTL 13, còn UDP dừng ở TTL tối đa 20 và chỉ có phản hồi đến hop 9. Kết quả chỉ cho thấy ICMP Echo tới được đích; để kiểm tra dịch vụ DNS hoạt động cần gửi một truy vấn DNS thực tới `8.8.8.8` riêng biệt.

## Danh mục ảnh bằng chứng

| Ảnh | Nội dung |
|---|---|
| [trace-udp-first6.png](../evidence/trace-udp-first6.png) | Sáu UDP probe đầu, TTL, cổng và payload |
| [trace-probe-ttl.png](../evidence/trace-probe-ttl.png) | TTL và thông tin IP của probe |
| [trace-icmp-quote-hop1.png](../evidence/trace-icmp-quote-hop1.png) | ICMP reply hop 1 và quoted UDP tuple |
| [trace-icmp-quote-hop3.png](../evidence/trace-icmp-quote-hop3.png) | ICMP reply hop 3 và quoted UDP tuple |
| [trace-no-destination-unreachable.png](../evidence/trace-no-destination-unreachable.png) | Không có ICMP type 3 trong capture |
| [trace-ttl10-no-matched-reply.png](../evidence/trace-ttl10-no-matched-reply.png) | Ba probe TTL 10 và không có reply khớp |
| [trace-multipath.png](../evidence/trace-multipath.png) | Nhiều responder cùng TTL; đối chiếu port/quote |
| [trace-echo-destination.png](../evidence/trace-echo-destination.png) | Echo request/reply đích, ID, sequence và RTT |

Console logs: `logs/traceroute-udp.txt`, `logs/traceroute-icmp.txt`. Capture: `Package/traceroute.pcapng`.
