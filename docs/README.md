# Tài liệu kỹ thuật iVMS-Web

Thư mục này chứa tài liệu chuyên sâu về tích hợp API, vận hành thực tế và kiến trúc bảo mật cho hệ thống **iVMS-Web (Multi-Device Hikvision Access Control Management System)**.

| Tài liệu | Đối tượng | Nội dung chính |
|---|---|---|
| [Tổng quan & Cài đặt (`../README.md`)](../README.md) | Quản trị viên & Lập trình viên | Tổng quan hệ thống, sơ đồ kiến trúc, danh mục tính năng theo module, cài đặt Windows Native và bảng biến môi trường `.env` |
| [Tích hợp REST API (`API_INTEGRATION.md`)](API_INTEGRATION.md) | Lập trình viên ERP / HRM / .NET / Python | Xác thực `X-API-Key`, cấp quyền 1 lệnh `provision-person`, thu hồi quyền `revoke-person`, đồng bộ thiết bị, tra cứu nhân sự/nhóm quyền và ví dụ mã nguồn C#, Python, curl |
| [Vận hành & Bảo mật (`OPERATIONS_AND_SECURITY.md`)](OPERATIONS_AND_SECURITY.md) | Quản trị viên hệ thống (SysAdmin / IT) | Cấu hình `factory_seed.local.json`, Sao lưu & Khôi phục, đẩy dữ liệu sang SQL Server, cầu nối vân tay USB `DS-K1F820-F`, xử lý sự cố (`401 Circuit Breaker`, `deployExceedMax`, Firewall LAN) và kiến trúc bảo mật OWASP |
