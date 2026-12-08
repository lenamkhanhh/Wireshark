# Rà bản PDF độ phân giải cao — 08/12/2026

## Bản xuất được kiểm tra

- PDF: **47 trang, 30 hình, 17 bảng**, đủ 13 thí nghiệm.
- Tên bộ nộp: `25120355_25120362_25120341.zip`; chỉ chứa một thư mục cùng tên, PDF và hai capture trong `Package/`. Không nộp lại capture SMTP được cung cấp.
- SHA-256 PDF: `6d5ea79ee6e477161e14c2a84d75f6b92f1dabc7270e8a0a2a94be0076d4a3e7`.
- SHA-256 ZIP: `725b277876b9ddf87600e8611f917f2367d2b8251424a8067295e703b7059b61`.

## Trình bày và ảnh bằng chứng

- Bìa tham khảo đúng report OOP được người dùng cung cấp: logo HCMUS, masthead, tiêu đề serif xanh trầm giữa hai đường kẻ; không bịa tên thành viên. Có mục lục liên kết/bookmark và đầu/chân trang thống nhất.
- Chữ nội dung Times New Roman 11 pt; bảng 9,3 pt; caption căn giữa. Cỡ chữ ảnh dự kiến khi in **8.05–9.60 pt**, kiểm tra bằng tỷ lệ pixel/điểm và phóng to bản render.
- Chụp lại đủ 30 ảnh PNG lossless 3840×2400 từ Wireshark 4.6.4, cùng Qt Fusion light và font packet DejaVu Sans Mono 12 pt ở 2×. Màu phân loại gói của Wireshark không phải thay đổi theme.
- 22 ảnh DNS/traceroute có console thật đi liền; 8 ảnh SMTP có payload trích từ capture được cung cấp, ghi rõ offline. Mỗi ảnh, caption và đoạn tương ứng nằm cùng trang; log đầy đủ vẫn giữ ở phụ lục A.
- Các vùng ảnh giữ nội dung liền mạch và cùng tỷ lệ, khung đỏ dạng vector. Ảnh gốc nguyên pixel; pixel ảnh được nhúng trong PDF khớp PNG nguồn. Không dựng lại chữ/số trong ảnh.
- Ảnh được sắp theo trình tự đọc: truy vấn/header → QNAME → cờ phản hồi → RR; root discovery → QNAME → fallback → truncation; Echo đầu → cuối → phản hồi đích. Danh mục hình tăng theo số hình.
- Đã sửa các chi tiết dễ mất bằng chứng: cổng UDP 44185↔53 và lengths36/84; QNAME của chính UDP frame3; địa chỉ SMTP đầy đủ; checkbox Retransmission/DupACK; `2e 0d 0a` frame34; bộ lọc TTL10 chỉ hiện45/46/47; hai router multipath `172.17.5.1` và `172.17.5.146` hiện đầy đủ.

## Kiểm tra đã thực hiện

- `python -m unittest discover -s tests -v`: **8 kiểm tra hồi quy DNS đạt**.
- `python -X utf8 scripts/verify_submission.py`: **155 điều kiện kiểm tra đạt**, gồm trường giao thức và số liệu trọng tâm, nguồn/frame của từng bộ lọc ảnh, 30 PNG 4K, theme/font, cỡ chữ ảnh, pixel ảnh nhúng, console/caption cùng trang, đủ 13 thí nghiệm, số hình/bảng liên tục, biên chữ, nội dung dựng lại, CRC/cấu trúc ZIP và byte từng thành phần.
- Dựng lại PDF độc lập ở `tmp/e2e-fixed/rebuilt.pdf`; nội dung từng trang khớp PDF nộp. SHA của PDF trong ZIP khớp tệp PDF xuất cuối.
- Render đủ 47 trang, xem các contact sheet và phóng to những trang chứa ảnh/bảng đã sửa. Đã lặp lại khi phát hiện protocol còn thu gọn, tooltip che chữ, cột bị rút gọn, mép crop cắt dòng hoặc chữ ảnh dưới 8 pt.
- Kiểm tra cú pháp các script dựng/chụp/đánh dấu/kiểm tra và chạy `git diff --check` trên mã/tài liệu; không đổi capture trong lượt làm lại giao diện báo cáo.

Kết quả máy đọc: `docs/e2e-fixed-results.json`; tỷ lệ ảnh: `docs/report-layout-audit.json`; hash PNG và vùng ảnh: `docs/evidence-hd-audit.json`; nguồn console: `docs/evidence-console.json`.

## Vòng rà lại trước khi nộp

Đã đọc lại đề DOCX và đối chiếu với chính PDF cuối, render đủ 47 trang và phóng to các hình/bảng trọng tâm. Bổ sung vùng danh sách gói SMTP để thấy ACK50 ở packet5, ACK31 ở packet7 và ACK85 ở packet9; các vùng này lấy từ PNG gốc đã có, không chụp/điều khiển desktop. Kiểm tra mới xác nhận chính các giá trị ACK nằm trong vùng ảnh thực sự được in. Caption hình30 đã ghi rõ Echo Reply packet176 (type0/code0), ghép với request153. Nới cột Packet của bảng6 để tiêu đề không bị ngắt từ.

Sau các chỉnh sửa này, chưa phát hiện thêm câu hỏi hoặc ảnh bằng chứng bắt buộc bị thiếu; chưa thấy mờ/tràn/đè hoặc cắt mất giá trị cần chứng minh. Không thay dữ liệu capture.

## Kết luận và giới hạn

Trong phạm vi lượt rà, không phát hiện thêm câu hỏi hoặc ảnh bằng chứng bắt buộc bị thiếu. Đã xử lý điểm trình bày console trước đây chỉ nằm ở phụ lục. Đây là kiểm tra bộ nộp, không phải cam kết điểm thay giảng viên.

Giữ đúng lịch sử DNS legacy1–46 (timeout ở console và thiếu response cuối); phiên xác minh47–100 là lần đo riêng, có forced TCP và đủ hai fallback. UDP traceroute chưa có bằng chứng tới đích; không tạo phản hồi giả để khớp kỳ vọng. Toàn bộ công việc chạy nền/WSL/Xvfb, không điều khiển desktop Windows.
