# Phần 2 — Phân tích SMTP (Experiments 6–9)

> Nguồn số liệu: `smtp-2026.pcapng`, dữ liệu giải mã tại `output/smtp-packets.json`. Số packet theo đúng capture này. TCP sequence/ACK hiển thị là số tương đối do Wireshark giải mã. Client là `10.35.3.213:51319`; server là `171.64.13.18:25`.

## Thực nghiệm 6 — Kết nối và cổng

**Câu 6.1 — Giao thức, cổng và vai trò.**

SMTP chạy trên TCP. Client dùng cổng nguồn tạm thời 51319 và kết nối tới cổng dịch vụ 25 của server. TCP cung cấp luồng byte tin cậy, có thứ tự, phát hiện mất segment và truyền lại; SMTP dựa vào luồng này để trao đổi các lệnh và phản hồi theo đúng thứ tự.

**Câu 6.2 — Yêu cầu kết nối, bắt tay và MSS.**

Packet 1 là yêu cầu kết nối của client (SYN), tức “telnet request” trong câu hỏi. Cờ SYN đánh dấu bước bắt đầu thiết lập kết nối. Bắt tay ba bước:

| Packet | Hướng | Cờ chính | Seq | Ack | MSS quảng bá |
|---:|---|---|---:|---:|---:|
| 1 | Client → server | SYN | 0 | 0 | 1460 byte |
| 2 | Server → client | SYN, ACK | 0 | 1 | 1363 byte |
| 3 | Client → server | ACK | 1 | 1 | Không có MSS trong packet này |

MSS xuất hiện trong tùy chọn TCP của hai SYN: client quảng bá 1460 byte (packet 1), server quảng bá 1363 byte (packet 2).

**Câu 6.3 — Lời chào ứng dụng đầu tiên.**

Packet 4 là lời chào SMTP `220 smtp-unencrypted.stanford.edu ESMTP Postfix` từ server. Server gửi thông điệp ứng dụng đầu tiên; client gửi lệnh sau lời chào.

## Thực nghiệm 7 — Số thứ tự và xác nhận

**Câu 7.1 — ACK của lời chào 220.**

Client xác nhận lời chào `220` trong packet 5 với `ACK=50`. Lời chào ở packet 4 có `Seq=1` và `TCP payload length=49`, vì vậy byte kế tiếp server sẽ gửi có số thứ tự `1 + 49 = 50`; ACK 50 xác nhận đã nhận đủ 49 byte.

**Câu 7.2 — Số thứ tự mà SYN chiếm.**

Không có byte payload ứng dụng nào đứng trước lời chào. SYN của server ở packet 2 chiếm một số thứ tự TCP dù không mang dữ liệu SMTP; vì vậy payload đầu tiên bắt đầu tại Seq 1, dài 49 byte và kết thúc ở ACK 50. Tương tự, packet 5 của client có `Seq=1`: SYN của client ở packet 1 chiếm Seq 0; packet 5 không có payload.

**Câu 7.3 — Kiểm tra Seq + Len ở hai chiều.**

| Dữ liệu | Packet | Seq | TCP payload | Seq kế tiếp | Packet ACK xác nhận |
|---|---:|---:|---:|---:|---:|
| `HELO mycomputer.stanford.edu` | 6 | 1 | 30 byte | 31 | 7 có ACK 31 |
| `250 smtp-unencrypted.stanford.edu` | 8 | 50 | 35 byte | 85 | 9 có ACK 85 |

Hai phép tính khớp: `1 + 30 = 31` và `50 + 35 = 85`.

## Thực nghiệm 8 — Trao đổi SMTP

**Câu 8.1 — Số packet, lệnh/phản hồi và lớp mã trả lời.**

Bộ lọc `tcp.len > 0` cho **19 packet**. Trong đó có lệnh/phản hồi SMTP, các đoạn dữ liệu email và một lần gửi lại TCP (packet 15). Bảng liệt kê toàn bộ trao đổi ứng dụng theo thứ tự; các packet ACK không payload không được tính trong 19 packet.

| Packet | Hướng | Seq | Ack | TCP len | Lệnh / phản hồi SMTP |
|---:|---|---:|---:|---:|---|
| 4 | Server → client | 1 | 1 | 49 | `220 smtp-unencrypted.stanford.edu ESMTP Postfix` — lời chào |
| 6 | Client → server | 1 | 50 | 30 | `HELO mycomputer.stanford.edu` |
| 8 | Server → client | 50 | 31 | 35 | `250 smtp-unencrypted.stanford.edu` |
| 10 | Client → server | 31 | 85 | 42 | `MAIL FROM: ms.frizzle@MagicSchoolBus.com` |
| 12 | Server → client | 85 | 73 | 14 | `250 2.1.0 Ok` |
| 14 | Client → server | 73 | 99 | 30 | `RCPT TO: emarx1@stanford.edu` |
| 15 | Client → server | 73 | 99 | 30 | TCP retransmission của dữ liệu packet 14; không giải mã thành lệnh SMTP mới |
| 18 | Server → client | 99 | 103 | 14 | `250 2.1.5 Ok` |
| 20 | Client → server | 103 | 113 | 6 | `DATA` |
| 22 | Server → client | 113 | 109 | 37 | `354 End data with <CR><LF>.<CR><LF>` |
| 24 | Client → server | 109 | 150 | 37 | Email data, header From |
| 26 | Client → server | 146 | 150 | 25 | Email data, header To |
| 28 | Client → server | 171 | 150 | 21 | Email data, header Subject |
| 30 | Client → server | 192 | 150 | 2 | Dòng trống ngăn header và body |
| 32 | Client → server | 194 | 150 | 62 | Body email |
| 34 | Client → server | 256 | 150 | 3 | Dấu kết thúc DATA; Wireshark reassemble IMF |
| 36 | Server → client | 150 | 259 | 37 | `250 2.0.0 Ok: queued as 779BA1200D2` |
| 38 | Client → server | 259 | 187 | 6 | `QUIT` |
| 40 | Server → client | 187 | 265 | 15 | `221 2.0.0 Bye` |

Các mã phản hồi lớp **2xx** cho biết thao tác thành công; **3xx** yêu cầu client tiếp tục cung cấp thông tin hoặc dữ liệu; **4xx** là lỗi tạm thời (có thể thử lại sau); **5xx** là lỗi lâu dài/từ chối thao tác trong trạng thái hiện tại.

**Câu 8.2 — Envelope và header thư.**

`MAIL FROM` ở packet 10 đặt người gửi là `ms.frizzle@MagicSchoolBus.com`; `RCPT TO` ở packet 14 đặt người nhận là `emarx1@stanford.edu`. Sau DATA, packet 24 và 26 có header `From: ms.frizzle@MagicSchoolBus.com` và `To: emarx1@stanford.edu`; packet 28 có `Subject: Field trip`. Server định tuyến thư theo envelope SMTP (`MAIL FROM`/`RCPT TO`), còn header From/To/Subject là thông tin thư người nhận đọc được. Giá trị From/To trong capture này trùng với địa chỉ envelope tương ứng.

**Câu 8.3 — Dấu kết thúc DATA và packet IMF.**

Sau phản hồi 354 ở packet 22, nội dung được gửi trong các packet 24, 26, 28, 30, 32 và 34. Packet 34 có TCP payload `2e:0d:0a`, tức `.<CR><LF>` (`.\r\n`), là dấu kết thúc nội dung DATA. SMTP dùng dòng chỉ có dấu chấm này để báo rằng phần thân thư đã xong. Wireshark reassemble nội dung và hiển thị lớp IMF ở packet 34: From, To, Subject và message text. Capture đánh dấu packet này có `smtp.eom`; nội dung IMF được reassemble từ sáu fragment.

**Câu 8.4 — Nội dung lộ ra và bảo mật submission.**

Capture là SMTP không mã hóa: người quan sát lưu lượng có thể đọc lệnh, địa chỉ envelope, header và nội dung thư; ví dụ chủ đề `Field trip` và phần thân `Today we're going inside a TCP packet. Seat belts, everyone!`. `AUTH` xác thực tài khoản và quyền gửi, nhưng tự nó không mã hóa phiên. Nếu chưa có TLS, thông tin xác thực có thể bị đọc trên đường truyền. STARTTLS nâng kết nối hiện tại lên TLS sau thương lượng; TLS mã hóa thông tin xác thực và nội dung ứng dụng. Cổng 25 thường dùng truyền thư giữa máy chủ; submission có xác thực thường dùng 587 với STARTTLS hoặc 465 với implicit TLS. Capture này chỉ có kết nối cổng 25, không thấy AUTH, mật khẩu hay STARTTLS/TLS, nên không kết luận thông tin xác thực đã được gửi hoặc bị lộ.

## Thực nghiệm 9 — Truyền lại, ACK lặp và đóng kết nối

**Câu 9.1 — Các packet bị Wireshark đánh dấu.**

Wireshark đánh dấu packet 15 là **TCP Retransmission (suspected retransmission)** của packet 14; packet 17 là **Duplicate ACK (#1)** của ACK trong packet 16. So sánh:

| Packet | Vai trò / cờ Wireshark | Seq | Ack | TCP len | TCP timestamp TSecr |
|---:|---|---:|---:|---:|---:|
| 14 | Gửi đầu tiên `RCPT TO` | 73 | 99 | 30 | 2309259881 |
| 15 | Retransmission nghi ngờ của packet 14 | 73 | 99 | 30 | 2309259881 |
| 16 | ACK đầu, được Wireshark gắn với packet 14 | 99 | 103 | 0 | 997623249 |
| 17 | Duplicate ACK #1, ACK trùng packet 16 | 99 | 103 | 0 | 997623294 |

**Câu 9.2 — Bản gốc có bị mất và vì sao có ACK lặp?**

Packet 14 và 15 cùng mang 30 byte từ Seq 73. ACK 16 xác nhận byte kế tiếp 103 (`73 + 30`); TSecr `997623249` của nó khớp TSval packet 14. TSecr `997623294` của ACK 17 khớp TSval packet 15. Các ACK/TSecr này cho thấy bản gốc đã tới server; packet 17 lặp ACK 103 sau khi server nhận lại cùng dữ liệu từ packet 15. Phản hồi `250 2.1.5 Ok` ở packet 18 (ACK 103) tiếp tục xác nhận lệnh RCPT đã được nhận.

Packet 15 xuất hiện 44.983 ms sau packet 14, còn ACK 16 xuất hiện sau packet 14 46.644 ms: bản truyền lại đã được gửi trước ACK gốc khoảng 1.661 ms. Packet 17 theo sau packet 16 khoảng 4 µs. Quan sát phù hợp với một lần truyền lại sớm khi ACK chưa quay về. Pcap không ghi trạng thái bộ định thời hay quyết định nội bộ của TCP, nên chưa xác định chắc tác nhân kích hoạt packet 15.

**Câu 9.3 — Bên đóng trước và chuỗi FIN/ACK.**

Sau phản hồi `221 2.0.0 Bye` ở packet 40 và ACK của client ở packet 41, **server gửi FIN trước** ở packet 42 (`Seq=202`, `Ack=265`). Client xác nhận FIN bằng packet 43 (`Ack=203`), rồi gửi FIN ở packet 44 (`Seq=265`, `Ack=203`). Server xác nhận FIN của client bằng packet 45 (`Ack=266`). FIN tiêu thụ một số thứ tự, nên ACK tăng thêm 1: packet 43 xác nhận FIN server (202 → 203), packet 45 xác nhận FIN client (265 → 266). Đây là quá trình đóng TCP bốn bước sau khi trao đổi SMTP kết thúc.

