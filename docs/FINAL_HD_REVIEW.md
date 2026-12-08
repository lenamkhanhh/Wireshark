# Rà cuối bộ nộp Wireshark — 09/12/2026

## Bản hiện hành

- PDF: **44 trang, 30 hình, 13 thí nghiệm, đủ 46 câu đánh số theo đề**.
- ZIP: `submission/25120355_25120362_25120341.zip`, chứa đúng một thư mục `25120355_25120362_25120341` với PDF và hai capture trong `Package/`; không nộp lại SMTP của đề.
- DNS: một phiên xác minh 54 frame. SMTP: 45 frame. Traceroute: 188 frame.
- SHA-256 PDF: `151890f895507d154261183f42a3c61add9febb65e09e3e30c108e7f7d2590d4`.
- SHA-256 ZIP: `7a38bc8e3edd30c16315404864edd8ba91fa2681da5cea28fd4d4eaab2285f25`.
- SHA-256 DNS: `3f4d823014e3937f80e982ce1619057f4d70a2b9aa0c32222d18349e20250453`.

## Bốn điểm đã sửa

1. Dùng duy nhất phiên DNS xác minh làm phần chính. Lọc đúng 54 frame từ lần thu không capture filter, giữ nguyên byte packet và timestamp; đánh số lại 1–54. Tính lại bảng, RTT, header/byte overhead, root referral và phụ lục; chụp lại đủ 12 ảnh DNS. Full transcript mới được đưa vào PDF. Forced TCP có phản hồi; hai lượt fallback có UDP TC=1 ở 32/44 và TCP referral đầy đủ ở 37/49. `No answer` là không có A answer trong referral, không phải TCP timeout.
2. TN9 phân biệt việc capture quan sát được với giả thuyết về bộ định thời truyền lại. Có retransmission và duplicate ACK/TSecr; không khẳng định bộ định thời nội bộ TCP đã hết hạn khi không có log phía gửi.
3. TN11 tính đúng chênh lệch RTT capture–console, không quy toàn bộ về làm tròn. Nêu khả năng khác mốc/cách đo và giới hạn chứng minh nguyên nhân; giải thích multipath có điều kiện.
4. Đánh số 46 câu, giữ toàn bộ tiểu ý theo DOCX. Gom các ảnh chung console thành nhóm cùng trang để giảm lặp và khoảng trống, không giảm body 11 pt hay cỡ chữ ảnh dưới 8 pt. Bìa, mục lục liên kết, bảng và caption đồng nhất.

## Kiểm tra đã thực hiện

- `python -m unittest discover -s tests -v`: 8/8 đạt.
- `main.py` chạy lại với cả ba capture, đối chiếu analyzer DNS với TShark trực tiếp: 10 response.
- `scripts/verify_submission.py`: **183 điều kiện đạt**; gồm byte/hash capture, frame/flags/length/timing trọng tâm, đủ câu, full console DNS, native PNG nhúng trong PDF, cỡ chữ ảnh, caption/console cùng trang, dựng lại PDF cùng nội dung, ZIP/CRC/byte từng thành viên.
- Render toàn bộ 44 trang của đúng PDF cuối, rà bố cục từng trang và phóng to nhóm ảnh DNS mới, bảng, SMTP/traceroute. Không thấy chữ tràn biên, bảng/ảnh đè nhau hay bằng chứng bị cắt ở phần đã rà.
- Không điều khiển desktop Windows. Ảnh được chụp trong màn hình Xvfb riêng của WSL, PNG 3840×2400 cùng Qt Fusion light và DejaVu Sans Mono 12 pt ở 2×. Khung đỏ là vector, ảnh gốc không sửa pixel.

## Giới hạn của bằng chứng

Một lần đo không chứng minh UDP luôn nhanh hơn TCP; trong phép đo A này TCP kể cả handshake nhanh hơn UDP. UDP traceroute không có phản hồi đích, còn ICMP Echo tới đích ở TTL13; báo cáo giữ đúng kết quả, không tạo phản hồi giả. Capture không cung cấp trực tiếp trạng thái bộ định thời TCP hay nguyên nhân chính xác của chênh lệch timestamp. Các giới hạn này được nêu trong báo cáo; kết quả kiểm tra không phải cam kết điểm chính thức.

Kết quả máy đọc: `docs/e2e-fixed-results.json`, `docs/report-layout-audit.json`, `docs/primary-dns-metrics.json`, `docs/evidence-hd-audit.json`.
