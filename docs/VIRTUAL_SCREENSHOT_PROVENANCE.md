# Ảnh bổ sung trên màn hình ảo

Ba ảnh là screenshot thật của Wireshark 4.6.4 trong Xvfb :91 (1800×1200), mở capture trong Package. Không đọc/chụp/điều khiển màn hình Windows; mọi thao tác X11 bị giới hạn ở DISPLAY=:91, QT_QPA_PLATFORM=xcb và không dùng Wayland. Ảnh gốc lưu nguyên pixel, chỉ PDF trích vùng và vẽ khung đỏ. Script tái tạo: scripts/virtual_evidence.py.

- `dns-root-qname.png`: SHA-256 `269a0b966918031af4471c3411b4a4f720e569e682e54fb603c4289b3be68bd8`
- `trace-echo-early.png`: SHA-256 `ba12a28f8a546b1fc6d8ea0e22d46206e6d2e6440df867edb4b0a786c7348e35`
- `trace-echo-late.png`: SHA-256 `0034cb2bc3b20cd80feaf62d88610df23ad67090c32f1fc56b11be0992e997d2`
