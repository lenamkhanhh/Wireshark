# Wireshark — DNS, SMTP & Traceroute

Project 2, Computer Networking, HK1/2026–2027. Nhóm: 25120355, 25120362, 25120341.

## Tệp nộp

- `submission/25120355_25120362_25120341.zip`: cấu trúc theo đề, PDF và hai capture trong `Package/`.
- `output/pdf/25120355_25120362_25120341.pdf`: báo cáo với 27 ảnh Wireshark có khung đỏ chỉ trường chứng minh.
- `Package/dns_udp_tcp.pcapng`: DNS thật qua WSL, gồm UDP, ép TCP và TC/fallback từ root server.
- `Package/traceroute.pcapng`: hai lần traceroute UDP và ICMP thật.
- `logs/`: console, lệnh và thông tin thu gói.
- `docs/part1-dns.md`, `docs/part2-smtp.md`, `docs/part3-traceroute.md`: câu trả lời thí nghiệm 1–13.
- `evidence/manifest.json`: chú thích, vị trí đánh dấu và ánh xạ thí nghiệm cho 27 ảnh cửa sổ thật. Khung đỏ được vẽ trên ảnh trong PDF; ảnh gốc giữ nguyên.

SMTP dùng `smtp-2026.pcapng` thầy cho, không nộp lại trong ZIP. Số gói SMTP tham chiếu file này; DNS/traceroute tham chiếu hai file cuối trong Package.

## Phạm vi quan sát

Thu trên eth0 Ubuntu WSL, không capture filter. Sau khi dừng, TShark lọc lưu lượng liên quan tạo bản public. Bản chưa lọc chỉ giữ cục bộ tại private-captures/, loại khỏi Git. Các bảng tách DNS nền và flow traceroute.

Giữ nguyên và giải thích sự khác biệt giữa thông báo timeout ở console forced TCP và trao đổi TCP thành công trong capture. Fallback đầu có response đầy đủ; debug retry sau thiếu response trước khi dừng. UDP trace dừng TTL20, ICMP tới đích TTL13. Không thay giới hạn quan sát bằng kết quả giả.

## Tái tạo

Python 3.10+, Wireshark/TShark; PDF cần ReportLab, Pillow và Arial trên Windows.

```powershell
python -m pip install -r requirements.txt
python -X utf8 main.py
python -X utf8 scripts/build_pdf.py
python -X utf8 package_submission.py --captures Package --pdf output/pdf/25120355_25120362_25120341.pdf --ids 25120355 25120362 25120341 --output submission
```

main.py tạo JSON/HTML hỗ trợ; PDF dùng các phần phân tích đã đối chiếu, không sử dụng trực tiếp mọi kết luận tự động trong JSON. Các script capture dùng Linux/WSL có quyền capture, dumpcap, nslookup, traceroute. Thu lại dữ liệu phải cập nhật số gói, câu trả lời, ảnh và bảng.

Đã chạy thu gói, phân tích và dựng PDF; chưa chạy test suite mã hỗ trợ. Không cam kết điểm số thay rubric giảng viên.

## Bản rà cuối và dàn trang

Bản PDF dùng bố cục học thuật một cột, Times New Roman 10.5 pt; ảnh trích vùng có đánh dấu đặt cạnh thí nghiệm, log đầy đủ ở phụ lục. Đã sửa tổng ICMP probes thành 50, thời gian UDP A+AAAA thành 114.190239 ms và cách so thời gian fallback. Hai chi tiết chưa có ảnh GUI riêng (QNAME root byte00 và Echo probes đầu/cuối) đã có bảng byte/trường trích trực tiếp từ capture ở phụ lục C. Chi tiết đối chiếu từng câu và các giới hạn còn lại: docs/SUBMISSION_REVIEW.md. Không khẳng định đã đạt toàn bộ điểm rubric.
