# Bố cục báo cáo Wireshark

Mẫu tham khảo là bản OOP `25120355_Composition_Report.pdf` do người dùng cung cấp. Bản Wireshark dùng cùng cách tổ chức bìa: tên trường/khoa, logo gốc, tiêu đề serif giữa hai đường kẻ xanh trầm, thông tin nhóm và thời điểm. Không thêm tên thành viên chưa được xác minh; ba mã số được giữ theo bộ nộp.

- Bìa riêng; mục lục một trang có liên kết và bookmark; tóm tắt/phương pháp trước nội dung chính; mỗi phần bắt đầu trang mới.
- Chữ nội dung Times New Roman 11 pt, giãn dòng 15,2 pt; bảng 9,3 pt; chú thích hình 9,3 pt và bảng 9,5 pt, căn giữa. Consolas dành cho dữ liệu/lệnh và log, không dùng làm chữ nội dung.
- Đầu trang và chân trang dùng một hệ chữ/màu; bìa không đánh số; trang sau bìa đánh số liên tục.
- Mỗi hình DNS/traceroute đi liền trích console thật, nhãn nguồn và phạm vi lần đo. Mỗi hình SMTP đi liền trích payload của capture được cung cấp, ghi rõ phân tích offline. Các đoạn trích dùng `[...]` khi đã chọn bớt dòng; log đầy đủ giữ ở phụ lục A.
- `panels` trong manifest xác định vùng giao diện liền mạch được hiển thị; `boxes` chỉ xác định khung đánh dấu. PDF giữ pixel ảnh gốc, không làm mịn hay dựng lại chữ giao diện. Các panel của một hình giữ cùng tỉ lệ và được căn giữa.
- `text_px` trong manifest giúp tính cỡ chữ ảnh dự kiến khi in: `text_px × points_per_pixel`. File `tmp/layout-refresh/layout-audit.json` ghi tỉ lệ, kích thước nguồn và cờ cỡ chữ tối thiểu 8 pt cho từng hình. Cờ này phải được đối chiếu với ảnh render, không dùng thay kiểm tra bằng mắt.

Mã dựng báo cáo chỉ đọc ảnh/capture/tài liệu nguồn; không thu gói hay điều khiển desktop Windows. Việc render thử lưu trong `tmp/layout-refresh/`; PDF nộp chỉ được dựng lại sau khi bộ ảnh và chú thích hoàn tất.
