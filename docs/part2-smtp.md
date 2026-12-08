# Phần 2 — Phân tích SMTP (Experiments 6–9)

> Nguồn số liệu: `smtp-2026.pcapng`, dữ liệu giải mã tại `output/smtp-packets.json`. Số packet theo đúng capture này. TCP sequence/ACK hiển thị là số tương đối do Wireshark giải mã. Client là `10.35.3.213:51319`; server là `171.64.13.18:25`.

## Thực nghiệm 6 — Kết nối và cổng

SMTP chạy trên TCP. Client dùng cổng nguồn tạm thời 51319 và kết nối tới cổng dịch vụ 25 của server. TCP cung cấp luồng byte tin cậy, có thứ tự, phát hiện mất segment và truyền lại; SMTP dựa vào luồng này để trao đổi các lệnh và phản hồi theo đúng thứ tự.

Packet 1 là yêu cầu kết nối của client (SYN), tức “telnet request” trong câu hỏi. Cờ SYN đánh dấu bước bắt đầu thiết lập kết nối. Bắt tay ba bước:

| Packet | Hướng | Cờ chính | Seq | Ack | MSS quảng bá |
|---:|---|---|---:|---:|---:|
| 1 | Client → server | SYN | 0 | 0 | 1460 byte |
| 2 | Server → client | SYN, ACK | 0 | 1 | 1363 byte |
| 3 | Client → server | ACK | 1 | 1 | Không có MSS trong packet này |

MSS xuất hiện trong tùy chọn TCP của hai SYN: client quảng bá 1460 byte (packet 1), server quảng bá 1363 byte (packet 2). Packet 4 là lời chào SMTP `220 smtp-unencrypted.stanford.edu ESMTP Postfix` từ server. Server gửi thông điệp ứng dụng đầu tiên; client gửi lệnh sau lời chào.

## Thực nghiệm 7 — Số thứ tự và xác nhận

Client xác nhận lời chào `220` trong packet 5 với `ACK=50`. Lời chào ở packet 4 có `Seq=1` và `TCP payload length=49`, vì vậy byte kế tiếp server sẽ gửi có số thứ tự `1 + 49 = 50`; ACK 50 xác nhận đã nhận đủ 49 byte.

Không có byte payload ứng dụng nào đứng trước lời chào. SYN của server ở packet 2 chiếm một số thứ tự TCP dù không mang dữ liệu SMTP; vì vậy payload đầu tiên bắt đầu tại Seq 1, dài 49 byte và kết thúc ở ACK 50. Tương tự, packet 5 của client có `Seq=1`: SYN của client ở packet 1 chiếm Seq 0; packet 5 không có payload.

Độ dài TCP 49 byte của lời chào ở packet 4 cùng ACK 50 ở packet 5 được thể hiện trong `evidence/smtp-greeting49.png`.

| Dữ liệu | Packet | Seq | TCP payload | Seq kế tiếp | Packet ACK xác nhận |
|---|---:|---:|---:|---:|---:|
| `HELO mycomputer.stanford.edu` | 6 | 1 | 30 byte | 31 | 7 có ACK 31 |
| `250 smtp-unencrypted.stanford.edu` | 8 | 50 | 35 byte | 85 | 9 có ACK 85 |

Hai phép tính khớp: `1 + 30 = 31` và `50 + 35 = 85`.

## Thực nghiệm 8 — Trao đổi SMTP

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

**Envelope và header thư:** `MAIL FROM` ở packet 10 đặt người gửi là `ms.frizzle@MagicSchoolBus.com`; `RCPT TO` ở packet 14 đặt người nhận là `emarx1@stanford.edu`. Sau DATA, packet 24 và 26 có header `From: ms.frizzle@MagicSchoolBus.com` và `To: emarx1@stanford.edu`; packet 28 có `Subject: Field trip`. Server định tuyến thư theo envelope SMTP (`MAIL FROM`/`RCPT TO`), còn header From/To/Subject là thông tin thư người nhận đọc được. Giá trị From/To trong capture này trùng với địa chỉ envelope tương ứng.

Sau phản hồi 354 ở packet 22, nội dung được gửi trong các packet 24, 26, 28, 30, 32 và 34. Packet 34 có TCP payload `2e:0d:0a`, tức `.<CR><LF>` (`.\r\n`), là dấu kết thúc nội dung DATA. SMTP dùng dòng chỉ có dấu chấm này để báo rằng phần thân thư đã xong. Wireshark reassemble nội dung và hiển thị lớp IMF ở packet 34: From, To, Subject và message text. Capture đánh dấu packet này có `smtp.eom`; nội dung IMF được reassemble từ sáu fragment.

Capture là SMTP không mã hóa: người quan sát lưu lượng có thể đọc lệnh, địa chỉ envelope, header và nội dung thư; ví dụ capture này để lộ chủ đề `Field trip` và phần thân `Today we're going inside a TCP packet. Seat belts, everyone!`. Lệnh `AUTH` dùng để xác thực tài khoản và cho server áp dụng quyền gửi tương ứng; bản thân AUTH không mã hóa phiên. Nếu AUTH được gửi khi chưa có TLS, thông tin xác thực có thể bị đọc trên đường truyền. STARTTLS nâng kết nối SMTP hiện tại lên TLS sau bước thương lượng; từ đó TLS mã hóa thông tin xác thực và nội dung ứng dụng trên đường truyền. Không thấy lệnh AUTH hay mật khẩu trong các packet đã giải mã, nên capture này không cho thấy thông tin xác thực đã được gửi hoặc bị lộ. Cổng 25 thường dùng cho truyền thư giữa máy chủ; gửi thư có xác thực (submission) thường dùng cổng 587 với STARTTLS hoặc cổng 465 với implicit TLS. Capture hiện tại chỉ chứng minh kết nối tới cổng 25 và không cho thấy STARTTLS/TLS.

## Thực nghiệm 9 — Truyền lại, ACK lặp và đóng kết nối

Wireshark đánh dấu packet 15 là **TCP Retransmission (suspected retransmission)** của packet 14; packet 17 là **Duplicate ACK (#1)** của ACK trong packet 16. So sánh:

| Packet | Vai trò / cờ Wireshark | Seq | Ack | TCP len | TCP timestamp TSecr |
|---:|---|---:|---:|---:|---:|
| 14 | Gửi đầu tiên `RCPT TO` | 73 | 99 | 30 | 2309259881 |
| 15 | Retransmission nghi ngờ của packet 14 | 73 | 99 | 30 | 2309259881 |
| 16 | ACK đầu, được Wireshark gắn với packet 14 | 99 | 103 | 0 | 997623249 |
| 17 | Duplicate ACK #1, ACK trùng packet 16 | 99 | 103 | 0 | 997623294 |

Packet 14 và 15 có cùng Seq, Ack và chiều dài payload: cả hai mang cùng 30 byte, bắt đầu tại Seq 73. Packet 16 xác nhận đến byte kế tiếp 103 (`73 + 30`), nên packet 14 đã tới được server. TSecr của packet 16 là `997623249`, bằng TSval của packet 14; TSecr của packet 17 là `997623294`, bằng TSval của packet 15. Thời điểm cũng cho thấy vì sao đã có lần gửi lại: packet 15 xuất hiện 44.983 ms sau packet 14, còn ACK 16 tới sau packet 14 46.644 ms — ACK gốc chỉ về client khoảng 1.661 ms sau khi client đã gửi lại segment. Packet 17 theo sau packet 16 khoảng 4 µs, lặp ACK 103; TSecr khớp TSval của packet 15, cho thấy server đã nhận bản gửi lại và ACK lặp lại. Vì vậy packet 14 không bị mất tại đường truyền tới server; client gửi lại vì ACK xác nhận packet 14 chưa quay về trước khi bộ định thời truyền lại hết hạn. Wireshark đánh dấu packet 15 là retransmission nghi ngờ; phản hồi `250 2.1.5 Ok` ở packet 18 (ACK 103) tiếp tục xác nhận lệnh RCPT đã được nhận.

Sau phản hồi `221 2.0.0 Bye` ở packet 40 và ACK của client ở packet 41, **server gửi FIN trước** ở packet 42 (`Seq=202`, `Ack=265`). Client xác nhận FIN bằng packet 43 (`Ack=203`), rồi gửi FIN ở packet 44 (`Seq=265`, `Ack=203`). Server xác nhận FIN của client bằng packet 45 (`Ack=266`). FIN tiêu thụ một số thứ tự, nên ACK tăng thêm 1: packet 43 xác nhận FIN server (202 → 203), packet 45 xác nhận FIN client (265 → 266). Đây là quá trình đóng TCP bốn bước sau khi trao đổi SMTP kết thúc.

