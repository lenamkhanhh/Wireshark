# Wireshark — DNS, SMTP & Traceroute

Project 2, Computer Networking, HK1/2026–2027. Nhóm: 25120355, 25120362, 25120341.

## Tệp nộp

- `submission/25120355_25120362_25120341.zip`: cấu trúc theo đề, PDF và hai capture trong `Package/`.
- `output/pdf/25120355_25120362_25120341.pdf`: báo cáo với 30 ảnh Wireshark PNG 3840×2400, cùng theme sáng và font, có khung đỏ chỉ trường chứng minh; console tương ứng đi liền từng ảnh.
- `Package/dns_udp_tcp.pcapng`: DNS thật qua WSL, gồm UDP, ép TCP và TC/fallback từ root server.
- `Package/traceroute.pcapng`: hai lần traceroute UDP và ICMP thật.
- `logs/`: console, lệnh và thông tin thu gói.
- `docs/part1-dns.md`, `docs/part2-smtp.md`, `docs/part3-traceroute.md`: câu trả lời thí nghiệm 1–13.
- `evidence/manifest.json`: chú thích, vị trí đánh dấu và ánh xạ thí nghiệm cho 30 ảnh cửa sổ thật. Khung đỏ được vẽ trên ảnh trong PDF; ảnh gốc giữ nguyên.

SMTP dùng `smtp-2026.pcapng` thầy cho, không nộp lại trong ZIP. Số gói SMTP tham chiếu file này; DNS/traceroute tham chiếu hai file cuối trong Package.

## Phạm vi quan sát

Thu trên eth0 Ubuntu WSL, không capture filter. Sau khi dừng, TShark lọc lưu lượng liên quan tạo bản public. Bản chưa lọc chỉ giữ cục bộ tại private-captures/, loại khỏi Git. Các bảng tách DNS nền và flow traceroute.

Bản DNS gồm hai lần đo: khung 1–46 là lần cũ, khung 47–100 là phiên xác minh hoàn chỉnh ngày 08/12/2026. Giữ nguyên byte và số thứ tự 46 khung cũ để kiểm chứng ảnh/số liệu. Lần cũ có console TCP timeout và thiếu response debug cuối; phiên mới chờ từng lệnh hoàn tất, có phản hồi forced TCP và đủ cả hai fallback. Không trộn hai lần đo để tính RTT. Transcript mới: `logs/verified-dns-20261208/nslookup-session.txt`. UDP trace dừng TTL20, ICMP tới đích TTL13.

## Tái tạo

Python 3.10+, Wireshark/TShark; PDF cần ReportLab, Pillow, Times New Roman và Consolas trên Windows.

```powershell
python -m pip install -r requirements.txt
python -X utf8 main.py
python -X utf8 scripts/build_pdf.py
python -X utf8 package_submission.py --captures Package --pdf output/pdf/25120355_25120362_25120341.pdf --ids 25120355 25120362 25120341 --output submission
```

main.py tạo JSON/HTML hỗ trợ; PDF dùng các phần phân tích đã đối chiếu, không sử dụng trực tiếp mọi kết luận tự động trong JSON. Các script capture dùng Linux/WSL có quyền capture, dumpcap, nslookup, traceroute. Thu lại dữ liệu phải cập nhật số gói, câu trả lời, ảnh và bảng.

Đã chạy thu gói, phân tích, dựng PDF và 8 kiểm tra hồi quy DNS, gồm so sánh kết quả công cụ với bộ lọc TShark trực tiếp. Chạy lại bằng `python -m unittest discover -s tests -v`. Không cam kết điểm số thay rubric giảng viên.

## Bản rà cuối và dàn trang

Bản PDF dùng bìa tham khảo báo cáo OOP được cung cấp, mục lục có liên kết, bố cục một cột và Times New Roman 11 pt; bảng/caption đồng nhất. Mỗi ảnh DNS/traceroute đi liền console thật; SMTP đi liền trích luồng offline được ghi rõ nguồn. Log đầy đủ vẫn ở phụ lục. Đã sửa tổng ICMP probes thành 50, thời gian UDP A+AAAA thành 114.190239 ms và cách so thời gian fallback. Toàn bộ 30 ảnh GUI, kể cả QNAME root byte00 và Echo probes đầu/cuối, được chụp lại trong Xvfb riêng của WSL, không điều khiển desktop Windows; nguồn ảnh tại `docs/VIRTUAL_SCREENSHOT_PROVENANCE.md`. Các bảng byte/trường ở phụ lục C vẫn giữ để đối chiếu. Chi tiết từng câu: `docs/SUBMISSION_REVIEW.md`; lần rà mới nhất: `docs/E2E_REVIEW_2026-12-08.md`.
