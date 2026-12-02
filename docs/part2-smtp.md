# Phần 2 — Phân tích SMTP (Experiments 6–9)

> Nguồn số liệu: `smtp-2026.pcapng`, dữ liệu giải mã tại `output/smtp-packets.json`. Số packet theo đúng capture này. TCP sequence/ACK hiển thị là số tương đối do Wireshark giải mã. Client là `10.35.3.213:51319`; server là `171.64.13.18:25`.

## Experiment 6 — Connection & Ports

SMTP chạy trên TCP. Client dùng cổng nguồn tạm thời 51319 và kết nối tới cổng dịch vụ 25 của server. TCP cung cấp luồng byte tin cậy, có thứ tự, phát hiện mất segment và truyền lại; SMTP dựa vào luồng này để trao đổi các lệnh và phản hồi theo đúng thứ tự.

Packet 1 là yêu cầu kết nối của client (SYN), tức “telnet request” trong câu hỏi. Cờ SYN đánh dấu bước bắt đầu thiết lập kết nối. Bắt tay ba bước:

| Packet | Hướng | Cờ chính | Seq | Ack | MSS quảng bá |
|---:|---|---|---:|---:|---:|
| 1 | Client → server | SYN | 0 | 0 | 1460 byte |
| 2 | Server → client | SYN, ACK | 0 | 1 | 1363 byte |
| 3 | Client → server | ACK | 1 | 1 | Không có MSS trong packet này |

MSS xuất hiện trong tùy chọn TCP của hai SYN: client quảng bá 1460 byte (packet 1), server quảng bá 1363 byte (packet 2). Packet 4 là lời chào SMTP `220 smtp-unencrypted.stanford.edu ESMTP Postfix` từ server. Server gửi thông điệp ứng dụng đầu tiên; client gửi lệnh sau lời chào.

## Experiment 7 — Sequence & Acknowledgment Numbers

Client xác nhận lời chào `220` trong packet 5 với `ACK=50`. Lời chào ở packet 4 có `Seq=1` và `TCP payload length=49`, vì vậy byte kế tiếp server sẽ gửi có số thứ tự `1 + 49 = 50`; ACK 50 xác nhận đã nhận đủ 49 byte.

ACK không chỉ bằng payload length 49 vì số thứ tự TCP bắt đầu tại 1 cho dữ liệu server. SYN của server ở packet 2 đã dùng sequence number 0 và chiếm một số thứ tự, nên payload ứng dụng đầu tiên bắt đầu tại Seq 1. Tương tự, packet 5 của client có `Seq=1`: SYN của client ở packet 1 chiếm Seq 0; packet 5 không có payload.

| Dữ liệu | Packet | Seq | TCP payload | Seq kế tiếp | Packet ACK xác nhận |
|---|---:|---:|---:|---:|---:|
| `HELO mycomputer.stanford.edu` | 6 | 1 | 30 byte | 31 | 7 có ACK 31 |
| `250 smtp-unencrypted.stanford.edu` | 8 | 50 | 35 byte | 85 | 9 có ACK 85 |

Hai phép tính khớp: `1 + 30 = 31` và `50 + 35 = 85`.

**Marked capture:** `evidence/smtp-handshake-ack.png` (frames 1–10: handshake, MSS, lời chào 220/ACK 50 và HELO).

## Experiment 8 — The SMTP Dialogue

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

**Marked capture:** `evidence/smtp-dialogue.png` (bộ lọc `tcp.len > 0`, 19 packet, envelope, phản hồi DATA và QUIT).

**Envelope và header thư:** `MAIL FROM` ở packet 10 đặt người gửi là `ms.frizzle@MagicSchoolBus.com`; `RCPT TO` ở packet 14 đặt người nhận là `emarx1@stanford.edu`. Sau DATA, packet 24 và 26 có header `From: ms.frizzle@MagicSchoolBus.com` và `To: emarx1@stanford.edu`; packet 28 có `Subject: Field trip`. Server định tuyến thư theo envelope SMTP (`MAIL FROM`/`RCPT TO`), còn header From/To/Subject là thông tin thư người nhận đọc được. Giá trị From/To trong capture này trùng với địa chỉ envelope tương ứng.

Sau phản hồi 354 ở packet 22, nội dung được gửi trong các packet 24, 26, 28, 30, 32 và 34. Packet 34 có TCP payload `2e:0d:0a`, tức `.<CR><LF>` (`.\r\n`), là dấu kết thúc nội dung DATA. SMTP dùng dòng chỉ có dấu chấm này để báo rằng phần thân thư đã xong. Wireshark reassemble nội dung và hiển thị lớp IMF ở packet 34: From, To, Subject và message text. Capture đánh dấu packet này có `smtp.eom`; nội dung IMF được reassemble từ sáu fragment.

**Marked capture:** `evidence/smtp-imf-endmarker.png` (frame 34: IMF đã reassemble và byte end marker `2e0d0a`).

Capture là SMTP không mã hóa: người quan sát lưu lượng có thể đọc lệnh, địa chỉ envelope, header và nội dung thư; ví dụ capture này để lộ chủ đề `Field trip` và phần thân `Today we're going inside a TCP packet. Seat belts, everyone!`. Không thấy lệnh AUTH hay mật khẩu trong các packet đã giải mã, vì vậy không thể kết luận thông tin xác thực bị lộ trong capture này. STARTTLS nâng kết nối SMTP hiện tại lên TLS sau lệnh thương lượng; sau khi TLS bắt đầu, nội dung ứng dụng được mã hóa trên đường truyền. Cổng 25 thường dùng cho truyền thư giữa máy chủ; gửi thư có xác thực (submission) thường dùng cổng 587 với STARTTLS hoặc cổng 465 với implicit TLS. Capture hiện tại chỉ chứng minh kết nối tới cổng 25 và không cho thấy STARTTLS/TLS.

## Experiment 9 — Retransmission, Duplicate ACK & Teardown

Wireshark đánh dấu packet 15 là **TCP Retransmission (suspected retransmission)** của packet 14; packet 17 là **Duplicate ACK (#1)** của ACK trong packet 16. So sánh:

| Packet | Vai trò / cờ Wireshark | Seq | Ack | TCP len | TCP timestamp TSecr |
|---:|---|---:|---:|---:|---:|
| 14 | Gửi đầu tiên `RCPT TO` | 73 | 99 | 30 | 2309259881 |
| 15 | Retransmission nghi ngờ của packet 14 | 73 | 99 | 30 | 2309259881 |
| 16 | ACK đầu, được Wireshark gắn với packet 14 | 99 | 103 | 0 | 997623249 |
| 17 | Duplicate ACK #1, ACK trùng packet 16 | 99 | 103 | 0 | 997623294 |

Packet 14 và 15 có cùng Seq, Ack và chiều dài payload: cả hai mang cùng 30 byte, bắt đầu tại Seq 73. Packet 16 xác nhận đến byte kế tiếp 103 (`73 + 30`). TSecr của packet 16 là `997623249`, TSval của packet 14; TSecr của packet 17 là `997623294`, TSval của packet 15. Server vì vậy phát ACK tương ứng sau khi thấy cả bản đầu lẫn bản gửi lại. Packet 17 tồn tại vì bản gửi lại đến server và tạo ra ACK lặp lại; ACK lặp không tự chứng minh packet 14 bị mất. Capture cho thấy Wireshark gọi packet 15 là retransmission nghi ngờ, nhưng packet 16 đã ACK dữ liệu và server sau đó chấp nhận RCPT bằng phản hồi `250 2.1.5 Ok` tại packet 18 (ACK 103). Không có bằng chứng rằng dữ liệu RCPT cuối cùng bị mất; lần gửi lại có thể do ACK gốc bị trễ hoặc không được client nhận kịp trước bộ định thời truyền lại. TSecr cho thấy ACK 16 liên hệ với TSval của bản đầu, còn ACK 17 liên hệ với TSval của bản gửi lại.

**Marked capture:** `evidence/smtp-retransmission.png` (frames 14–17: retransmission, duplicate ACK, Seq/Ack và TSecr).

Sau phản hồi `221 2.0.0 Bye` ở packet 40 và ACK của client ở packet 41, **server gửi FIN trước** ở packet 42 (`Seq=202`, `Ack=265`). Client xác nhận FIN bằng packet 43 (`Ack=203`), rồi gửi FIN ở packet 44 (`Seq=265`, `Ack=203`). Server xác nhận FIN của client bằng packet 45 (`Ack=266`). FIN tiêu thụ một số thứ tự, nên ACK tăng thêm 1: packet 43 xác nhận FIN server (202 → 203), packet 45 xác nhận FIN client (265 → 266). Đây là quá trình đóng TCP bốn bước sau khi trao đổi SMTP kết thúc.

**Marked capture:** `evidence/smtp-fin.png` (frames 38–45: QUIT/221 và chuỗi FIN/ACK đóng kết nối).
