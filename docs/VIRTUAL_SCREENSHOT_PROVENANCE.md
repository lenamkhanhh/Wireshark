# Nguồn bộ ảnh Wireshark độ phân giải cao

Toàn bộ **30 ảnh** trong `evidence/` được chụp lại trực tiếp từ Wireshark 4.6.4 trên các màn hình Xvfb riêng trong WSL. Mỗi ảnh là PNG lossless **3840 × 2400 pixel**. Tất cả dùng Qt Fusion light và font packet/details/bytes **DejaVu Sans Mono 12 pt ở mức hiển thị 2×**. Màu phân loại gói mặc định của Wireshark được giữ nguyên (ví dụ gói lỗi có nền đỏ); đây là màu theo dữ liệu, không phải trộn theme sáng/tối.

Các màn hình ảo `:92` đến `:96` không dùng màn hình Windows hay WSLg. Mọi lệnh GUI nhận `DISPLAY` riêng, `QT_QPA_PLATFORM=xcb` và không có `WAYLAND_DISPLAY`. Không đọc/chụp/điều khiển desktop Windows; không tạo lại chữ hoặc giá trị giao thức bằng đồ họa hay mô hình sinh ảnh.

Nguồn dữ liệu mở trong GUI:

- DNS: `Package/dns_udp_tcp.pcapng`, chỉ phiên xác minh hoàn chỉnh 54 frame, đánh số 1–54. Đã chụp lại đủ 12 ảnh DNS sau khi chuyển sang capture này; không dùng ảnh hay console của lần đo cũ trong PDF. Byte và timestamp của từng packet giữ nguyên từ bản thu không lọc 80 frame. Script `scripts/measure_primary_dns.py` xuất toàn bộ số liệu và hash vào `docs/primary-dns-metrics.json`.
- SMTP: `smtp-2026.pcapng` được cung cấp trong đề; không tạo phiên SMTP mới.
- Traceroute: `Package/traceroute.pcapng` của hai lần trace đã ghi.

Script chụp: `scripts/recapture_evidence_hd.py`. Cấu hình từng ảnh, bộ lọc, frame được chọn và trường cần mở: `docs/evidence-hd-specs.json`. Một số ảnh dùng cột tùy chỉnh trong chính Wireshark để hiện các giá trị cần so sánh trong một vùng dễ đọc; không sửa dữ liệu packet.

Ảnh PNG gốc lưu nguyên pixel. `panels` trong manifest chọn vùng giao diện liền mạch để đưa vào PDF, giữ cùng tỷ lệ trong một hình; `boxes` tạo khung đỏ dạng vector. Không làm mờ/phóng nội suy để giả tăng độ phân giải. OCR chỉ hỗ trợ xác định tọa độ; phải xem ảnh thật để xác nhận nội dung, không dùng kết quả OCR thay dữ liệu giao thức.

Hash SHA-256 từng PNG, vùng ảnh dùng trong PDF và kết quả dò trường: `docs/evidence-hd-audit.json`. Tệp này giữ cả các regex OCR không khớp; lỗi OCR không đồng nghĩa thiếu bằng chứng trên ảnh.

`docs/evidence-console.json` cung cấp console thật đi liền mỗi ảnh DNS/traceroute. Với SMTP, đoạn bên cạnh là payload trích từ capture được cung cấp và ghi rõ phân tích offline. Toàn bộ log đầy đủ giữ ở phụ lục A.

`tmp/layout-refresh/layout-audit.json` ghi kích thước pixel nguồn và cỡ chữ ảnh dự kiến khi in. Kiểm tra cuối đối chiếu pixel ảnh nhúng trong PDF, xác nhận caption và console cùng trang, rồi render từng trang để xem bằng mắt.
