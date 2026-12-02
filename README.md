# Wireshark — DNS, SMTP & Traceroute

## Trạng thái bản ngày 02/12/2026

Đã chạy thu gói thật qua Ubuntu WSL: DNS có UDP, forced TCP và TC/fallback; traceroute có UDP và ICMP. Capture nộp nằm ở `Package/`, console và lệnh ở `logs/`, câu trả lời thực nghiệm ở `docs/part1-dns.md`, `docs/part2-smtp.md`, `docs/part3-traceroute.md`. Bộ phân tích đã được chạy trên cả ba capture; chưa chạy test suite. Những giới hạn/mâu thuẫn console–capture được ghi rõ trong báo cáo.

PDF nằm ở `output/pdf/25120355_25120362_25120341.pdf`, ZIP cấu trúc đề ở `submission/25120355_25120362_25120341.zip`. **Chưa đủ rubric: còn thiếu bộ ảnh Wireshark có đánh dấu trường chứng minh.** Không coi bản này là bản đã đạt toàn bộ 100 điểm. Phần hướng dẫn ban đầu bên dưới được giữ để tái chạy bộ công cụ; trạng thái “chưa có capture” chỉ mô tả đầu vào ban đầu.

Capture được bắt không có capture filter; bản public đã lọc sau khi dừng bằng TShark để loại lưu lượng ngoài bài. Các số gói trong báo cáo tham chiếu bản cuối trong `Package/`. Bản unfiltered chỉ lưu cục bộ tại `private-captures/`, không đẩy GitHub. SMTP dùng capture thầy cung cấp; không nằm trong ZIP nộp.

Bộ mã hỗ trợ phân tích ngoại tuyến cho Project 2. Chưa chạy kiểm thử theo yêu cầu. Không tạo dữ liệu mạng giả.

## Chạy trên Windows

Yêu cầu Python 3.10+ và Wireshark kèm TShark. Không cần pip package.

```powershell
python main.py
python main.py --input . --output output --ids 25120355 25120362 25120341
```

Đọc `smtp-2026.pcapng`, `dns_udp_tcp.pcapng`, `traceroute.pcapng` tại thư mục đầu vào hoặc `Package/`. File nào thiếu được ghi `MISSING_CAPTURE`. Kết quả là `output/analysis.json`, dữ liệu gói JSON và `output/report.html`; mở HTML trong trình duyệt, Print → Save as PDF. Kiểm tra thủ công kết luận và hình trước khi nộp.

## Thu dữ liệu còn thiếu

Dùng Linux/WSL có `dumpcap`, `nslookup`, `traceroute`. Các script trong `scripts/` phải được người dùng chạy trên giao diện mạng đúng. Quyền capture cần được cấu hình sẵn hoặc chạy với quyền phù hợp. Không mặc định rằng root server sẽ trả TC=1: phải quan sát capture thật. WSL có thể cần bắt gói trên giao diện máy ảo tương ứng.

## Yêu cầu nộp của đề

Đề chấm **capture thật + báo cáo PDF**, không chấm mã nguồn. SMTP đã có; hiện DNS và traceroute chưa có ở thư mục ban đầu. Báo cáo phải có câu trả lời 13 thí nghiệm, console tương ứng, số gói và ảnh Wireshark có khoanh/đánh dấu trường chứng minh. HTML tự sinh là bản hỗ trợ, không tự thay thế các bằng chứng đó.

```text
25120355_25120362_25120341.zip
└── 25120355_25120362_25120341/
    ├── Package/
    │   ├── dns_udp_tcp.pcapng
    │   └── traceroute.pcapng
    └── 25120355_25120362_25120341.pdf
```

Không nộp lại SMTP capture theo đề. Không đưa code/log/JSON vào Package. ZIP mã nguồn của bộ công cụ này không phải ZIP nộp đúng đề.
