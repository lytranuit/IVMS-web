# Hướng dẫn Vận hành & Kiến trúc Bảo mật

Tài liệu này hướng dẫn chi tiết cách cấu hình triển khai thực tế, sao lưu/khôi phục, đồng bộ SQL Server, cài đặt đầu đọc vân tay USB, xử lý các sự cố phần cứng Hikvision thường gặp và các lớp bảo mật được áp dụng trong **iVMS-Web**.

---

## Phần 1: Hướng dẫn Vận hành Thực tế

### 1.1. Khai báo danh mục thiết bị & cửa bằng `config/factory_seed.local.json`
Thay vì nhập tay hàng chục thiết bị trong lần cài đầu tiên, bạn có thể khai báo tập trung qua file seed cục bộ (tệp `*.local.json` đã nằm trong `.gitignore`, tuyệt đối không bị commit lên Git):

1. Sao chép file mẫu:
   ```powershell
   Copy-Item config\factory_seed.example.json config\factory_seed.local.json
   ```
2. Đảm bảo trong `.env` có dòng:
   ```ini
   FACTORY_SEED_FILE=config/factory_seed.local.json
   ```
3. Chỉnh sửa `config/factory_seed.local.json` theo cấu trúc chuẩn:
   - `area_names`: Danh sách các Khu vực hiển thị theo đúng thứ tự mong muốn trên `/devices` và `/doors`.
   - `dismantled_hosts`: Danh sách IP các bộ điều khiển đã tháo dỡ (nếu có) để bỏ qua khi nạp tự động.
   - `devices`: Danh sách thiết bị kèm `name`, `host` (ví dụ `192.168.1.201`), `port`, `model`, `serial`, `username`, `password`, `door_count`, `device_type` (`Access Controller` hoặc `T&A Controller`), `area_name`, và `door_labels` ánh xạ từng kênh cửa `1..4` (`code`, `name`, `room_no`, `area`).
   - `isapi_door_rules`: Quy tắc tùy chọn hỗ trợ chuẩn hóa mã cửa khi chạy `rescan-doors`.
   - `doors_markdown`: Bảng Markdown mô tả danh mục nhóm cửa mặc định (chỉ nạp khi bảng `access_groups` còn trống).
4. Khi server khởi động (`start-native.ps1`), hệ thống tự động nạp các thiết bị chưa tồn tại và **mã hóa ngay mật khẩu thiết bị bằng Fernet (`enc:...`)** trong SQLite.

---

### 1.2. Quy trình Sao lưu & Khôi phục Trực tuyến (`/backup`)

Trang **`/backup`** (yêu cầu quyền `ADMIN`) cho phép sao lưu và khôi phục dữ liệu không cần dừng máy chủ thủ công:

- **Sao lưu nóng (Hot Backup)**:
  - Sử dụng trực tiếp API `sqlite3.backup` trên chế độ WAL để chụp nhất quán toàn bộ file cơ sở dữ liệu ngay khi server đang ghi log sự kiện.
  - Đóng gói `hikaccess.db`, toàn bộ ảnh khuôn mặt trong `app/static/uploads/faces/` và metadata `manifest.json` thành tệp `.zip` lưu tại thư mục `BACKUP_DIR` (mặc định `backups/`).
- **Lịch sao lưu tự động hằng ngày**:
  - Cấu hình `enabled`, giờ/phút chạy (ví dụ `02:00` hằng ngày) và `keep_count` (mặc định giữ 14 bản gần nhất theo `BACKUP_RETENTION_COUNT`).
  - Nên kết hợp copy định kỳ thư mục `backups/` sang ổ đĩa mạng (NAS) hoặc máy chủ dự phòng khác.
- **Quy trình khôi phục an toàn (Restore)**:
  - Có thể chọn khôi phục trực tiếp từ một bản backup trên server (`POST /api/v1/backup/{filename}/restore`) hoặc tải lên tệp `.zip` / `.db` từ máy quản trị (`POST /api/v1/backup/restore-upload`, giới hạn 500 MB).
  - Trước khi ghi đè dữ liệu hiện tại, hệ thống **tự động thực hiện 3 bước bảo vệ**:
    1. Kiểm tra an toàn tệp nén (chống **Zip Slip**, giới hạn số tệp & dung lượng giải nén tối đa 2 GB).
    2. Xác thực toàn vẹn SQLite và kiểm tra đủ các bảng cốt lõi (`users`, `devices`, `persons`, `access_groups`).
    3. Tự động chụp một bản sao lưu khẩn cấp **`pre_restore_*.zip`** để có thể quay lui ngay lập tức nếu chọn nhầm bản backup.

---

### 1.3. Cấu hình đẩy sự kiện sang Microsoft SQL Server (`/sql-server`)

Module **`/sql-server`** thay thế hoàn toàn chức năng *Apply to Database* của iVMS-4200 với độ ổn định cao hơn:

1. **Thiết lập kết nối**:
   - Nhập `Host` (ví dụ `192.168.1.100`), `Port` (`1433`), `Database` (ví dụ `HR_Database`), `Username`, `Password`, `Schema` (`dbo`), `Table` (ví dụ `access_events_log`).
   - Chọn **Driver Preference**: Mặc định `auto` sẽ **ưu tiên pure-TDS `pymssql`** (tránh hoàn toàn lỗi `IM004` của Windows ODBC Driver Manager khi chạy tiến trình nền) và tự động chuyển sang `pyodbc` nếu `pymssql` không khả dụng.
2. **Ánh xạ 9 cột chuẩn iVMS-4200**:
   - `employee_no` (`ID`), `event_datetime` (`datetime`), `event_date` (`date`), `event_time` (`time`), `direction` (`status`), `device_name` (`device`), `device_serial` (`deviceno`), `person_name` (`person_name`), `card_no` (`card`).
   - Dùng nút **Preview SQL** để xem trước câu lệnh `CREATE TABLE` / `INSERT` và nhấn **Test Connection** trước khi bật đồng bộ (`enabled = true`).
3. **Cơ chế chống trùng, retry & hiệu năng triệu bản ghi**:
   - Chỉ đẩy các sự kiện có mã nhân viên hợp lệ (khi bật `only_valid_auth`).
   - Mỗi câu lệnh chèn sử dụng điều kiện **`IF NOT EXISTS`** theo cặp khóa `(ID, datetime)` giúp chạy song song an toàn với lịch sử sẵn có của iVMS-4200 mà không gây trùng dữ liệu.
   - Sự kiện mới được đẩy theo lô (`BATCH_COMMIT_SIZE = 50`). Nếu SQL Server mất kết nối tạm thời, sự kiện vẫn nằm an toàn trong hàng đợi SQLite (`sql_synced = 0`) và tự động đẩy bù khi kết nối phục hồi (hoặc bấm **Sync Now**).
   - Hệ thống tự tạo các **Partial Index** (`ix_access_events_sql_pending`, `ix_access_events_sql_errors`) giúp thống kê hàng đợi trên bảng có hàng triệu sự kiện phản hồi dưới **`15 ms`**.

---

### 1.4. Sử dụng Đầu đọc Vân tay USB `DS-K1F820-F` (Tích hợp sẵn & Tự động bật mặc định)

Dự án đã **đóng gói sẵn bộ SDK chính hãng Hikvision `FPModule_SDK` V2.2.1** (cả 64-bit `FPModule_SDK_x64.dll` và 32-bit `FPModule_SDK_x86.dll`) tại `drivers\dsk1f820f\` và **tự động khởi chạy Local USB Bridge (`http://127.0.0.1:18820`)** ngay khi server Windows khởi động (`USB_FP_BRIDGE_AUTO_START=true`):

1. **Trên máy chủ (hoặc máy vừa chạy server vừa cắm đầu đọc USB `DS-K1F820-F`)**:
   - Không cần sao chép DLL hay chạy thêm lệnh thủ công — hệ thống tự đọc PE header để chọn đúng bản `x64`/`x86` khớp với Python (có cầu nối `csc.exe /platform:x86` dự phòng nếu chỉ có DLL 32-bit).
   - Mở **Persons → Add / Edit → Credential → Fingerprint (+)** — giao diện đã **chọn mặc định sẵn `Mode: Local (USB)` / `DS_K1F820_F`**, hiển thị trạng thái sẵn sàng, ảnh vân tay 256×360 và hướng dẫn nhấn 3 lần (`Lần 1/3 → Nhấc tay → Lần 2/3 → Lần 3/3`) theo thời gian thực.
2. **Trên máy trạm nhân sự khác trong mạng LAN (chỉ cắm đầu đọc USB, không chạy web server)**:
   - Nhấp đúp **`start-usb-bridge.bat`** ở thư mục dự án (hoặc chạy `.\venv\Scripts\python.exe tools\dsk1f820_local_bridge.py`). Bridge mở tại `http://127.0.0.1:18820` (bật sẵn CORS) để trình duyệt kết nối ngay vào đầu đọc USB cắm trên máy trạm đó.
3. *(Thay thế không cần đầu đọc USB)*: Bất cứ lúc nào cũng có thể tích chuyển sang chế độ **`Card Reader`** trong popup `Add Fingerprint` để quét trực tiếp qua máy chấm công / thiết bị có cảm biến vân tay trong LAN (`CaptureFingerPrint`), hoặc kéo toàn bộ 10 slot vân tay từ thiết bị bằng nút **Lấy vân tay từ thiết bị**.

---

### 1.5. Tự động khởi chạy cùng Windows (Windows Task Scheduler)

Trên máy chủ triển khai chính, có thể bật chế độ tự động khởi động **iVMS-Web** ngay khi bật nguồn máy tính (không cần đăng nhập màn hình khóa / Remote Desktop):

1. **Bật tự động khởi động (1-click)**:
   - Nhấp đúp **`enable-autostart.bat`** (hoặc chạy `.\enable-autostart.ps1` bằng PowerShell) và chấp nhận quyền Administrator (UAC).
   - Script sẽ tự đăng ký Windows Scheduled Task tên **`iVMS-Web-AutoStart`** với cấu hình tối ưu cho máy chủ:
     - **Trigger**: `AtStartup` (độ trễ `PT15S` 15 giây để card mạng LAN khởi tạo xong IP) + `AtLogOn` (dự phòng an toàn — `start-native.ps1` tự kiểm tra `logs\server.pid` và cổng lắng nghe nên không chạy trùng tiến trình).
     - **Principal**: `NT AUTHORITY\SYSTEM` với `RunLevel = Highest` (không đòi lưu mật khẩu tài khoản Windows, không bị gián đoạn khi đổi mật khẩu).
     - **Settings**: `AllowStartIfOnBatteries`, `DontStopIfGoingOnBatteries`, `StartWhenAvailable`, `ExecutionTimeLimit = PT0S` (không tự dừng sau 72 giờ), `MultipleInstances = IgnoreNew`.
     - **TEMP/TMP an toàn**: Khi chạy dưới `SYSTEM`, `start-native.ps1` tự động tạo và trỏ `TEMP`/`TMP` vào thư mục `logs\tmp` ngay trong thư mục ứng dụng.
2. **Gỡ bỏ tự động khởi động (1-click)**:
   - Nhấp đúp **`disable-autostart.bat`** (chấp nhận UAC) để xóa sạch task `iVMS-Web-AutoStart`.

---

### 1.6. Xử lý Sự cố Thường gặp (Troubleshooting)

#### A. Thiết bị báo trạng thái `Auth Error (401 Circuit Breaker)`
- **Nguyên nhân**: Mật khẩu ISAPI cấu hình trong iVMS-Web không khớp với thiết bị. Bộ điều khiển Hikvision (đặc biệt dòng `DS-K2604T`) sẽ tự động khóa tài khoản `admin` trong **30 phút** nếu nhận quá ~5–7 request HTTP 401 liên tiếp.
- **Cơ chế bảo vệ**: Ngay sau **1 lần** nhận HTTP `401`, hệ thống lập tức ngắt các request tiếp theo, đặt `status='auth_error'` và loại thiết bị khỏi vòng lặp polling/status nền.
- **Cách khắc phục**:
  1. Kiểm tra lại mật khẩu đăng nhập web của thiết bị (nếu thiết bị đã bị khóa từ trước bởi phần mềm khác, chờ hết thời gian khóa hoặc khởi động lại nhẹ theo quy trình nội bộ).
  2. Vào **Devices → Edit** thiết bị đó → nhập mật khẩu chính xác → nhấn **Save**. Hệ thống sẽ tự động gỡ trạng thái `auth_error` và kết nối lại.

#### B. Cảnh báo `deployExceedMax` & Kiến trúc Tối ưu Kết nối ISAPI cho `DS-K2604T` (`uIP/0.9`)
- **Đặc thù phần cứng nhúng `DS-K2604T` / `DS-K2600` (`uIP/0.9`)**:
  - Web server nhúng chạy trên stack TCP tối giản `uIP/0.9` chỉ hỗ trợ **~4–8 phiên HTTP/TCP đồng thời** và **1 phiên `AlertStream` duy nhất** tại một thời điểm.
  - Mỗi truy vấn quét lịch sử `POST /ISAPI/AccessControl/AcsEvent?format=json` đọc tuần tự bộ nhớ flash của bộ điều khiển và tiêu tốn khoảng **4–5 giây CPU MCU** (ngay cả khi không có sự kiện mới), trong khi `GET /ISAPI/System/deviceInfo` và `GET /ISAPI/AccessControl/AcsWorkStatus` chỉ mất **20–35 ms** trên kết nối Keep-Alive ấm.
  - Nếu mở/đóng socket TCP mới liên tục (`Connection: close`) hoặc quét `AcsEvent` dồn dập (ví dụ mỗi 5 giây), bảng socket `TIME_WAIT` của `uIP/0.9` sẽ cạn kiệt và MCU quá tải 100%, gây mất kết nối liên tục trên cả iVMS-Web lẫn iVMS-4200.
- **Các lớp tối ưu đã tích hợp trong iVMS-Web (`device_connection_manager`)**:
  1. **Persistent HTTP/1.1 Keep-Alive Pool + Tái sử dụng Digest Nonce & Capability Cache**: Mỗi bộ điều khiển duy trì tối đa `1` kết nối Keep-Alive ấm (`max_connections=2`, `keepalive_expiry=45s`, đóng sạch TCP `FIN` khi tắt server), chia sẻ `DigestAuth` nonce và cache `capabilities` (TTL 30 phút) cùng cấu hình `major`/`AcsWorkStatus` giữa các tác vụ, giảm mỗi chu kỳ đọc từ 4 HTTP request / 3 TCP handshake xuống còn **1 HTTP request trên 0 kết nối TCP mới**.
  2. **Per-Device Priority Concurrency Gate**: Tuần tự hóa toàn bộ request ISAPI (ngoài kênh `AlertStream` riêng) trên từng cặp `host:port`, ưu tiên thao tác người dùng/điều khiển cửa/Apply quyền (`PRIORITY_INTERACTIVE`) hơn tác vụ nền (`PRIORITY_BACKGROUND`), và tự nhường kết nối hoàn toàn khi đang chạy Apply hàng loạt.
  3. **Kiến trúc Event-Driven phối hợp `AlertStream` ↔ `Poller` ↔ `Fast-Poll`**:
     - Khi `AlertStream` đang kết nối ổn định (`connected`): **không** quét `AcsEvent` dồn dập; chỉ đối soát bù (reconciliation) mỗi **5 phút (300 giây)** và ngay sau khi khởi động / kết nối lại để cắt giảm >90% tải đọc flash.
     - Khi thiết bị trả `deployExceedMax` (slot `AlertStream` đang bị `iVMS-4200` desktop giữ): tự chuyển sang chế độ `slot_busy` với **Fast-Poll 20 giây** (1 chủ sở hữu duy nhất, Poller 60s bỏ qua hoàn toàn để không quét chồng, giới hạn tối đa 6 trang/nhịp và cửa sổ khởi tạo 15 phút chống vòng lặp backfill quá hạn), đồng thời giãn backoff thử lại `AlertStream` theo cấp số nhân **`120s → 240s → 480s → 600s`**.
  4. **Single-Flight Coalescing & Short-TTL Cache cho `/doors`**: Trạng thái cửa được cache ngắn hạn **12 giây** và gộp đồng thời (single-flight) theo khu vực/thiết bị với `AUTO_REFRESH_MS = 15s`, giúp mở nhiều tab `/doors` cùng lúc không làm tăng tải ISAPI xuống mạch (nhấn nút **Làm mới trạng thái** hoặc sau lệnh mở/đóng cửa vẫn dùng `force=1` để đọc trực tiếp).
  5. **Chống nhảy Offline giả (Online/Offline Hysteresis)**: Kiểm tra sức khỏe nền (`60s`) bỏ qua `GET deviceInfo` thừa nếu thiết bị vừa có hoạt động sống (`AlertStream` hoặc phản hồi ISAPI thành công trong `55s` gần nhất), sử dụng timeout an toàn `10s`, và yêu cầu **3 lần lỗi liên tiếp** (khi không có tín hiệu sống trong `90s`) mới chuyển sang `Offline` — còn lỗi xác thực `HTTP 401` vẫn ngắt mạch ngay lập tức.
- **Khuyến nghị vận hành khi chạy song song với `iVMS-4200`**:
  - Để đạt độ trễ sự kiện `<1 giây` và tải MCU thấp nhất (~0.2 truy vấn `AcsEvent`/phút), nên **tắt chức năng giữ kết nối/giám sát trực tiếp trên iVMS-4200 desktop** (hoặc chỉ bật iVMS-4200 khi cần cấu hình phần cứng đặc thù) để iVMS-Web nắm kênh `AlertStream` độc quyền.
  - Nếu bắt buộc mở song song `iVMS-4200` thường trực, hệ thống vẫn vận hành ổn định ở chế độ `Fast-Poll 20s` trên kết nối Keep-Alive duy nhất mà không làm nghẽn mạch `DS-K2604T`.
  - **Lưu ý khi dừng server**: Luôn dùng `.\stop-native.ps1` thay vì kill nóng từ Task Manager để tiến trình đóng sạch toàn bộ socket `AlertStream` và Keep-Alive pool bằng gói TCP `FIN`, tránh thiết bị giữ slot treo thêm nhiều phút.

#### C. Máy khác trong mạng LAN không truy cập được cổng `8000`
1. Kiểm tra trong `.env` đã đặt `HOST=0.0.0.0` và `PORT=8000`.
2. Nhấp đúp `enable-lan-firewall.bat` (chấp nhận quyền Administrator / UAC) để tạo rule Windows Firewall cho phép inbound TCP `8000`.
3. Kiểm tra bằng PowerShell trên máy chủ:
   ```powershell
   Get-NetTCPConnection -LocalPort 8000 -State Listen
   Invoke-WebRequest -Uri "http://127.0.0.1:8000/login" -UseBasicParsing
   ```

#### D. Bộ điều khiển `DS-K2604T` (`uIP/0.9`) bị reset kết nối khi đồng bộ người dùng / thẻ
- **Nguyên nhân**: Stack TCP nhúng `uIP/0.9` trên firmware cũ dễ gửi TCP `RST` nếu HTTP client tách header và JSON/XML body thành 2 gói ghi riêng.
- **Cơ chế tự xử lý**: `HikvisionAdapter` tự phát hiện lỗi ngắt kết nối và tự động chuyển sang chế độ **HTTP/1.1 Single-Write** (gửi toàn bộ request trong 1 lần `write()` duy nhất) cho các lần gọi sau trên cùng thiết bị.

---

## Phần 2: Kiến trúc Bảo mật & Hardening

### 2.1. Mã hóa Mật khẩu At-Rest (Fernet) & Bảo vệ Dữ liệu Sinh trắc học
- Mật khẩu kết nối thiết bị (`devices.password`) và mật khẩu SQL Server (`third_party_db_configs.password_encrypted`) được mã hóa đối xứng bằng **Fernet (`AES-128-CBC + HMAC-SHA256`)** với tiền tố `enc:`.
- Khóa mã hóa lấy từ `ENCRYPTION_KEY` (hoặc tự động dẫn xuất SHA-256 từ `SECRET_KEY` nếu `ENCRYPTION_KEY` để trống).
- Khi khởi động, `_migrate_plaintext_secrets` tự động mã hóa bất kỳ bản ghi plaintext cũ nào trong DB.
- API serialization **không bao giờ** trả về mật khẩu thiết bị/SQL Server (chỉ trả cờ `has_password: true`) và **không bao giờ** trả về dữ liệu sinh trắc học thô (`template_data` của vân tay — chỉ trả `has_template`, `finger_no`, `template_size`).
- Mật khẩu tài khoản quản trị Web được băm bằng **`bcrypt`**.

### 2.2. Phân quyền theo Vai trò (RBAC)

| Vai trò | Phạm vi quyền hạn |
|---|---|
| **`ADMIN`** | Toàn quyền hệ thống: quản lý thiết bị, điều khiển cửa từ xa, quản lý Access Group & Apply xuống thiết bị, quản lý Nhân sự, cấu hình SQL Server, Sao lưu & Khôi phục, tạo/thu hồi API Key, xem Audit Log |
| **`HR`** | Quản lý Nhân sự (tạo/sửa/xóa trên DB, nhập/xuất CSV, ảnh khuôn mặt, thẻ từ, vân tay, đồng bộ nhân sự xuống thiết bị, gọi `provision-person` / `revoke-person`); xem thiết bị, trạng thái cửa, sự kiện và nhóm quyền |
| **`VIEWER`** | Chỉ đọc (`GET`): xem Dashboard, danh sách thiết bị, trạng thái cửa, danh sách nhân sự, nhóm quyền, tra cứu/xuất sự kiện ra vào |

### 2.3. Bảo vệ CSRF (Double-Submit Cookie)
- Mọi phiên đăng nhập trình duyệt (`access_token` lưu trong cookie `HttpOnly`, `SameSite=Lax`) được cấp kèm cookie `csrf_token`.
- Tất cả các request làm thay đổi dữ liệu (`POST`, `PUT`, `PATCH`, `DELETE`) từ trình duyệt bắt buộc gửi header `X-CSRF-Token` khớp hằng-thời-gian (`hmac.compare_digest`) với cookie `csrf_token`, nếu thiếu hoặc sai sẽ trả về **`403 Forbidden`**.
- Các lời gọi API stateless sử dụng **`X-API-Key`** hoặc **`Authorization: Bearer ...`** được miễn kiểm tra CSRF một cách an toàn.

### 2.4. Bảo vệ Webhook Thiết bị (`/api/v1/events/hikvision-push`)
- Mặc định `WEBHOOK_ALLOWED_DEVICE_IPS_ONLY=true`: Chỉ chấp nhận đẩy sự kiện từ địa chỉ IP nguồn trùng với `Device.host` của một thiết bị đang hoạt động (`is_active=True`) trong DB. Mọi IP lạ bị từ chối bằng **`403 Forbidden`**.
- Hỗ trợ xác thực bổ sung qua header **`X-Webhook-Token`** khớp với biến `WEBHOOK_SECRET` (sử dụng `hmac.compare_digest`), và kiểm tra chữ ký `X-Event-Signature` (`HMAC-SHA256`) nếu cấu hình `DEVICE_SECRET`.

### 2.5. Rate Limiting, Security Headers & An toàn File Upload
- **Brute-force Login Rate Limiter**: Giới hạn số lần đăng nhập sai theo IP trên cả `/login` (Web) và `/api/v1/auth/login` (API), cấu hình qua `LOGIN_RATE_LIMIT_MAX_ATTEMPTS` (mặc định 10) và `LOGIN_RATE_LIMIT_WINDOW_SECONDS` (mặc định 300 giây). Khi vượt ngưỡng trả về **`429 Too Many Requests`** kèm header `Retry-After`.
- **HTTP Security Headers**: Middleware tự động gắn `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(self), microphone=(), geolocation=()`.
- **Upload ảnh khuôn mặt an toàn**: Kiểm tra **Magic Bytes** thực sự của tệp (chỉ chấp nhận JPEG `\xff\xd8\xff`, PNG `\x89PNG`, WEBP `RIFF...WEBP`), giới hạn dung lượng `5 MB`, và đổi tên tệp sang `face_<uuid>.<ext>` (không bao giờ dùng tên tệp do client gửi lên).

### 2.6. Checklist An toàn trước khi Commit / Push Git
1. **Không bao giờ track các file chứa thông tin nội bộ**: Kiểm tra `git status` để chắc chắn `.env`, `config/factory_seed.local.json`, `hikaccess.db*`, `backups/`, `logs/`, `app/static/uploads/` đều đang bị bỏ qua bởi `.gitignore`.
2. **Không hardcode dữ liệu nhạy cảm** vào mã nguồn hay tài liệu (không chứa IP thực tế của nhà máy, mật khẩu, chuỗi serial thiết bị thật, tên cơ sở dữ liệu thật hay đường dẫn cá nhân).
3. **Chạy bộ kiểm thử hồi quy bảo mật** trước khi push:
   ```powershell
   .\venv\Scripts\python.exe -m pytest tests/test_security_hardening.py -v
   ```
   Bài test `test_zero_hardcoded_secrets_in_git_tracked_files` sẽ tự động quét toàn bộ tệp được Git quản lý để đảm bảo **`0` rò rỉ**.
