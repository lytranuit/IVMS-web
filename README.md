# iVMS-Web — Multi-Device Hikvision Access Control Management System

Nền tảng Web quản lý kiểm soát cửa ra vào đa thiết bị **Hikvision** qua giao thức **ISAPI** theo phong cách **iVMS-4200**, tối ưu triển khai nhẹ trên **Windows Native + SQLite WAL** (không yêu cầu Docker hay dịch vụ cơ sở dữ liệu nặng).

Hệ thống hỗ trợ quản trị tập trung hàng chục bộ điều khiển cửa và thiết bị sinh trắc học trong cùng mạng LAN — từ bộ điều khiển nhiều cửa `DS-K2604T` (vi điều khiển `uIP/0.9`), thiết bị nhận diện khuôn mặt `DS-K1T320MFWX`, đến máy chấm công vân tay/thẻ từ `DS-K1A802AMF-B` — đồng thời đồng bộ sự kiện thời gian thực sang **Microsoft SQL Server** và cung cấp **REST API tích hợp ERP/HRM**.

---

## Điểm nổi bật

- **Triển khai siêu nhẹ (Windows Native + SQLite WAL)**: Chạy trực tiếp bằng Python `venv` + `uvicorn` + `SQLite WAL` (`PRAGMA journal_mode=WAL`, `busy_timeout=30000`), không cần cài Docker hay SQL Server riêng (vẫn hỗ trợ chuyển sang PostgreSQL qua `DATABASE_URL` khi cần).
- **Trải nghiệm quản trị chuẩn iVMS-4200 trên trình duyệt**: Cây thư mục nhân sự đa cấp, quản lý nhóm quyền cửa 2 cột `Trái ↔ Phải`, thanh công cụ `Apply All` / `Apply Changes` / `Applying Status`, và giám sát trạng thái toàn bộ cửa thời gian thực.
- **Tương thích sâu phần cứng Hikvision**:
  - Hỗ trợ **HTTP/1.1 Single-Write** tự động fallback cho vi điều khiển `uIP/0.9` (`DS-K2604T`) để tránh lỗi ngắt kết nối khi gửi payload `POST`/`PUT`.
  - **401 Circuit Breaker** bảo vệ phần cứng khỏi bị khóa tài khoản 30 phút khi sai mật khẩu ISAPI.
  - **Tự động chuyển Fast-Poll 5s** khi thiết bị dùng chung kênh `AlertStream` đơn với phần mềm iVMS-4200 khác (`deployExceedMax`), kết hợp Poller 60s đối soát chống mất log.
- **Đồng bộ sự kiện sang Microsoft SQL Server (Apply to Database)**: Đẩy tự động sự kiện ra/vào có mã nhân viên qua pure-TDS (`pymssql`) hoặc ODBC (`pyodbc`), chống trùng bằng `IF NOT EXISTS`, hàng đợi retry theo lô, tối ưu **Partial Index** xử lý hàng triệu bản ghi dưới `15 ms`.
- **Bảo mật chuẩn OWASP**: Mã hóa mật khẩu thiết bị & SQL Server at-rest bằng **Fernet (`enc:...`)**, phân quyền RBAC (`ADMIN` / `HR` / `VIEWER`), CSRF double-submit cookie, bảo vệ Webhook theo IP thiết bị / `X-Webhook-Token`, Rate Limiting chống brute-force và Audit Log đầy đủ.

---

## Kiến trúc hệ thống

```mermaid
flowchart LR
    subgraph Devices["Cụm thiết bị Hikvision (LAN)"]
        D1["DS-K2604T (4 cửa, uIP/0.9)"]
        D2["DS-K1T320MFWX (Khuôn mặt / Thẻ)"]
        D3["DS-K1A802AMF-B (Vân tay / Thẻ)"]
    end

    subgraph Core["iVMS-Web Server (FastAPI + Uvicorn)"]
        AD["Hikvision ISAPI Adapter\nDigest Auth | Single-Write uIP/0.9\n401 Circuit Breaker"]
        EV["Realtime Ingestion Engine\nAlertStream | Fast-Poll 5s\nHTTP Push Webhook | Poller 60s"]
        API["REST API & Web UI\nJWT / Cookie + CSRF | X-API-Key\nRBAC + Rate Limiter + Audit Log"]
        DB[("SQLite WAL / PostgreSQL\nFernet Encrypted Credentials\nPartial Indexes")]
        BK["Online Backup Service\nSQLite Hot Backup + Faces ZIP"]
    end

    subgraph Clients["Tích hợp & Người dùng"]
        UI["Web UI (iVMS-4200 UX)\nDashboard, Persons, Doors, Groups"]
        USB["USB Bridge (127.0.0.1:18820)\nDS-K1F820-F (FPModule_SDK.dll)"]
        SQL[("Third-Party SQL Server\npymssql TDS / pyodbc\nIF NOT EXISTS + Batch Retry")]
        ERP["Hệ thống nội bộ ERP / HRM\nC# / Python / REST Client\nHeader: X-API-Key"]
    end

    Devices <-->|"ISAPI HTTP/HTTPS Digest"| AD
    Devices -->|"AlertStream / Webhook / AcsEvent"| EV
    AD <--> DB
    EV --> DB
    API <--> DB
    DB <--> BK

    UI <-->|"Cookie JWT + X-CSRF-Token"| API
    UI -.->|"CORS Localhost"| USB
    EV -->|"Batch Push (Apply to DB)"| SQL
    ERP <-->|"REST API (X-API-Key)"| API
```

---

## Danh mục tính năng theo Module

### 1. Dashboard & Quản lý Thiết bị (`/dashboard`, `/devices`)
- Quản lý tập trung hàng chục bộ điều khiển phân nhóm theo **Khu vực (`area_name`)**.
- Tự động kiểm tra kết nối (`Test Connection`, `Test All`), nhận diện model, firmware, số serial và capabilities (`UserInfo`, `CardInfo`, `AcsEvent`, `RemoteControlDoor`, `FDLib`, `RightPlan`).
- Gắn mã cửa (`door_labels`) và đọc đối chiếu tên cửa vật lý / trạng thái đầu đọc trực tiếp từ ISAPI (`read-door-names`) mà không ghi đè cấu hình thiết bị.
- **401 Circuit Breaker**: Khi thiết bị trả về HTTP `401 Unauthorized`, hệ thống lập tức ngắt chuỗi thử Digest và đánh dấu `status='auth_error'`, bỏ qua trong các chu kỳ polling nền để **tránh kích hoạt khóa tài khoản 30 phút** trên bộ điều khiển `DS-K2604T`. Khi quản trị viên cập nhật lại mật khẩu đúng, trạng thái khóa tự động được giải phóng.
- **Tương thích `uIP/0.9`**: Tự động chuyển sang cơ chế gửi HTTP/1.1 trong 1 lần ghi TCP (`single-write`) đối với các bộ điều khiển nhúng `uIP/0.9` hay ngắt kết nối khi header và body bị tách gói.

### 2. Nhân sự & Cây Phòng ban (`/persons`)
- **Cây thư mục tổ chức đa cấp**: Tạo/sửa/xóa phòng ban lồng nhau, tùy chọn **`Show Persons in Sub Organization`** để xem toàn bộ nhân sự thuộc thư mục con.
- **Thao tác hàng loạt**: Chọn nhiều nhân sự để chuyển phòng ban (`bulk-change-folder`), gán/thay thế nhóm quyền (`bulk-assign-groups`), hoặc xóa hàng loạt (`bulk-delete`, tùy chọn xóa đồng bộ trên thiết bị cho `ADMIN`).
- **Nhập / Xuất CSV**: Tải file mẫu (`import-template.csv`), nhập hàng loạt nhân sự + thẻ từ (`import-csv`), xuất danh sách theo bộ lọc hiện tại (`export.csv`).
- **Ảnh khuôn mặt & Gia hạn nhanh**: Tải file ảnh (kiểm tra **Magic Bytes** thực tế JPEG/PNG/WEBP, lưu tên file UUID an toàn) hoặc **chụp trực tiếp qua Webcam** (`face-base64`); hỗ trợ cập nhật nhanh thời hạn hiệu lực (`validity_start` / `validity_end` — nút `Extend`).
- **Thẻ từ & Đa vân tay (`slots 1..10`)**:
  - Hỗ trợ gắn nhiều thẻ từ và gợi ý số thẻ từ các lần quẹt gần nhất (`recent-card-swipes`).
  - Hỗ trợ tối đa **10 mẫu vân tay / nhân sự (`finger_no = 1..10`)** với 3 phương thức thu thập:
    1. Quét trực tiếp từ đầu đọc mạng qua ISAPI `CaptureFingerPrint` (`/api/v1/persons/fingerprints/capture`).
    2. Đồng bộ/kéo hàng loạt đa vân tay từ thiết bị phần cứng qua `FingerPrintUpload` (`pull-from-device` & `import`).
    3. Quét tại máy trạm qua đầu đọc USB **`DS-K1F820-F`** sử dụng bridge cục bộ [`tools/dsk1f820_local_bridge.py`](tools/dsk1f820_local_bridge.py).

### 3. Nhóm quyền Cửa (`/access-groups`)
- **Thanh công cụ chuẩn iVMS-4200**: `Add`, `Delete` (hỗ trợ xóa nhiều nhóm), `Apply All to Device`, `Apply Changes to Device`, và theo dõi nhật ký tiến độ `Applying Status`.
- **Giao diện chọn 2 cột Trái ↔ Phải**: Chọn Nhân sự (lọc theo phòng ban / từ khóa) và Điểm cửa (nhóm theo Khu vực & Thiết bị) trực quan.
- **Theo dõi trạng thái đồng bộ chi tiết**: Phân loại rõ `All applied`, `To be applied`, `Partially applied`, `Apply failed` cho từng nhóm.
- **Đối soát hai chiều với phần cứng**:
  - `rescan-doors`: Quét chỉ-đọc tên cửa vật lý trên các bộ điều khiển và tự khớp vào các nhóm cửa.
  - `sync-members-from-devices` & `import-from-devices`: Quét `UserInfo`/`CardInfo`/`doorRight` từ thiết bị để tự động nạp nhân sự và đối chiếu thành viên vào nhóm quyền hiện có.

### 4. Giám sát & Điều khiển Cửa từ xa (`/doors`)
- Giám sát trạng thái thời gian thực toàn bộ cửa trên toàn hệ thống trong **`< 100 ms`** (gọi song song `/ISAPI/AccessControl/AcsWorkStatus`):
  - Trạng thái **Khóa điện** (Đóng / Mở).
  - Trạng thái **Cảm biến từ cánh cửa** (Cửa đóng / Cửa mở).
  - **Chế độ cửa** (Bình thường / Luôn mở / Luôn đóng).
  - Phân biệt rõ **Đầu đọc Online** và **Kênh dự phòng (Spare)**.
- Thẻ lọc nhanh theo Khu vực và trạng thái cửa.
- Điều khiển đóng/mở cửa từ xa (`open`, `close`, `alwaysOpen`, `alwaysClose`, `resume`) giới hạn quyền **`ADMIN`** và ghi nhận đầy đủ vào **Audit Log**.

### 5. Sự kiện Ra/Vào & Đồng bộ Microsoft SQL Server (`/events`, `/sql-server`)
- **Đa lớp thu nhận sự kiện thời gian thực (Zero Event Loss)**:
  1. **`AlertStream` (ISAPI long-polling)** duy trì kết nối liên tục với từng thiết bị.
  2. **HTTP Push Webhook** (`/api/v1/events/hikvision-push`) cho thiết bị cấu hình HTTP Listening / Alarm Host.
  3. **Tự động chuyển `Fast-Poll 5s`**: Khi chạy song song với phần mềm iVMS-4200 khác chiếm mất kênh `AlertStream` đơn (`deployExceedMax`), hệ thống tự động chuyển riêng thiết bị đó sang quét `AcsEvent` mỗi **5 giây** (không xung đột slot stream).
  4. **Background Poller 60s**: Đối soát định kỳ toàn cụm thiết bị đảm bảo không bỏ sót bản ghi sau sự cố mạng.
- **Đẩy dữ liệu sang Third-Party SQL Server (`/sql-server`)** — tương đương tính năng *Apply to Database* của iVMS-4200:
  - Chuẩn 9 cột ánh xạ linh hoạt (`ID`, `Authentication Date and Time`, `Authentication Date`, `Authentication Time`, `Direction`, `Device Name`, `Device Serial No.`, `Person Name`, `Card No.`) kèm xem trước câu lệnh `CREATE TABLE` / `INSERT`.
  - Kết nối ưu tiên pure-TDS **`pymssql`** (tránh lỗi Windows ODBC Driver Manager `IM004` trong tiến trình chạy nền) và tự động fallback sang **`pyodbc`**.
  - Chống trùng bản ghi bằng `IF NOT EXISTS`, đẩy theo lô (`batch size = 50`) và tự động retry khi SQL Server tạm gián đoạn.
  - Tối ưu **Partial Index** (`ix_access_events_sql_pending`, `ix_access_events_sql_errors`) giúp truy vấn thống kê `/api/v1/sql-server/status` trên hàng triệu bản ghi chỉ mất **`< 15 ms`**.

### 6. Sao lưu & Khôi phục Trực tuyến (`/backup`)
- **Sao lưu nóng (Hot Backup)** cơ sở dữ liệu SQLite WAL (sử dụng API `sqlite3.backup`) đóng gói cùng thư mục ảnh khuôn mặt (`app/static/uploads/faces`) thành tệp `.zip` kèm `manifest.json`.
- **Lịch sao lưu tự động hằng ngày**: Cấu hình giờ/phút và số bản lưu giữ (`keep_count`) ngay trên giao diện Web.
- **Khôi phục an toàn (Safe Restore)**:
  - Hỗ trợ khôi phục từ bản lưu trên server hoặc tải lên file `.zip` / `.db` (tối đa 500 MB).
  - Tự động tạo bản sao lưu dự phòng **`pre_restore_*.zip`** trước khi ghi đè.
  - Kiểm tra toàn vẹn cấu trúc SQLite (`PRAGMA integrity_check`, bảng bắt buộc `users`, `devices`, `persons`, `access_groups`) và chống tấn công **Zip Slip** / **Path Traversal**.

### 7. Tích hợp LAN & External REST API (`/api-integration`, `/docs`)
- Tạo, bật/tắt và thu hồi **API Key** (`hik_...`) theo phân quyền `ADMIN` / `HR` / `VIEWER` (chỉ lưu hash SHA-256 trong DB).
- Xác thực qua header `X-API-Key` hoặc `Authorization: Bearer <token>`, tự động miễn kiểm tra CSRF cho request API stateless.
- Cung cấp sẵn API cấp quyền 1 lệnh (`provision-person`), thu hồi quyền khi nghỉ việc (`revoke-person`), đồng bộ thiết bị và tra cứu nhóm quyền/nhân sự kèm tài liệu Swagger UI tại `/docs`.

---

## Cấu trúc thư mục dự án

```text
IVMS-web/
├── app/
│   ├── adapters/            # HikvisionAdapter (ISAPI Digest, uIP/0.9 single-write, AcsWorkStatus, FP) & MockAdapter
│   ├── api/v1/              # REST API routers (devices, persons, folders, access_groups, events, sql_server, backup, integrations, auth, audit_logs)
│   ├── core/                # config.py, database.py (SQLite WAL), security.py (Fernet, JWT, bcrypt, RateLimiter), csrf.py, deps.py
│   ├── models/              # SQLAlchemy 2.0 ORM models
│   ├── schemas/             # Pydantic schemas
│   ├── services/            # Business logic (alert_stream, poller, sql_server_service, backup_service, person_service, access_group_service, device_service, api_key_service...)
│   ├── static/              # CSS/JS tĩnh & thư mục uploads/faces/
│   ├── templates/           # Giao diện Jinja2 phong cách iVMS-4200
│   ├── dashboard.py         # Web UI routes (/dashboard, /devices, /persons, /access-groups, /doors, /events, /sql-server, /backup, /api-integration, /audit-logs)
│   └── main.py              # FastAPI entrypoint, lifespan (migrations, indexes, Fernet migration, background loops), SecurityHeaders & CSRF middleware
├── alembic/                 # Database migrations
├── config/
│   └── factory_seed.example.json   # Mẫu khai báo thiết bị/khu vực/cửa ban đầu (copy thành factory_seed.local.json)
├── docs/
│   ├── README.md                   # Chỉ mục tài liệu
│   ├── API_INTEGRATION.md          # Đặc tả REST API tích hợp ERP/HRM (C#, Python, curl)
│   └── OPERATIONS_AND_SECURITY.md  # Vận hành thực tế, USB bridge, troubleshooting & kiến trúc bảo mật
├── tests/                   # Bộ kiểm thử pytest & OWASP security regression suite
├── tools/
│   └── dsk1f820_local_bridge.py    # Local HTTP bridge (127.0.0.1:18820) cho đầu đọc vân tay USB DS-K1F820-F
├── .env.example             # Mẫu biến môi trường
├── requirements.txt         # Thư viện Python
├── start-native.bat         # Nhấp đúp để khởi động nhanh trên Windows
├── start-native.ps1         # Script PowerShell khởi chạy server chạy nền (detached WMI) & kiểm tra health
├── stop-native.ps1          # Script PowerShell dừng server mềm (gửi TCP FIN giải phóng AlertStream)
└── enable-lan-firewall.bat  # Mở cổng TCP 8000 trên Windows Defender Firewall cho mạng LAN
```

---

## Hướng dẫn Cài đặt & Vận hành trên Windows Native

### 1. Yêu cầu môi trường
- **Hệ điều hành**: Windows 10 / 11 hoặc Windows Server 2016+ (64-bit).
- **Python**: **Python 3.11 hoặc 3.12** (khuyến nghị chọn *Add Python to PATH* khi cài đặt).
- **Mạng**: Máy chủ cùng lớp mạng LAN (hoặc định tuyến được) tới cổng HTTP/HTTPS (`80`/`443`) của các thiết bị Hikvision và cổng `1433` của SQL Server (nếu bật đồng bộ SQL Server).

### 2. Cài đặt ban đầu
Mở PowerShell tại thư mục dự án (ví dụ `D:\Apps\IVMS-web`):

```powershell
# 1. Tạo môi trường ảo Python và cài đặt thư viện
python -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Tạo file cấu hình môi trường từ mẫu
Copy-Item .env.example .env

# 3. (Tùy chọn) Tạo file danh mục thiết bị/khu vực mẫu để nạp tự động lần đầu
Copy-Item config\factory_seed.example.json config\factory_seed.local.json
```

> **Quan trọng**: Mở `.env` và thiết lập tối thiểu:
> - `SECRET_KEY`: tạo chuỗi ngẫu nhiên 64 ký tự hex bằng lệnh:
>   ```powershell
>   .\venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
>   ```
> - `DEFAULT_ADMIN_PASSWORD`: đặt mật khẩu mạnh cho tài khoản `admin` khởi tạo lần đầu.
> - `TIMEZONE`: ví dụ `Asia/Ho_Chi_Minh`.

### 3. Khởi động, Dừng & Mở Firewall LAN

| Tác vụ | Lệnh / Cách chạy | Ghi chú |
|---|---|---|
| **Khởi chạy (Giao diện nhấp đúp)** | Nhấp đúp `start-native.bat` | Gọi `start-native.ps1`, chạy server nền ổn định và in link Local + LAN |
| **Khởi chạy (PowerShell)** | `.\start-native.ps1` | Tự đọc `HOST`/`PORT` từ `.env`, tách tiến trình nền (`logs\server.pid`), chờ health check HTTP 200 |
| **Dừng server an toàn** | `.\stop-native.ps1` | Thực hiện graceful shutdown trước để đóng socket `AlertStream` sạch bằng TCP FIN, tránh treo slot trên thiết bị |
| **Mở cổng mạng LAN** | Nhấp đúp `enable-lan-firewall.bat` (chấp nhận UAC) | Tạo Windows Firewall Inbound Rule `Hik Access System LAN (TCP 8000)` cho phép các máy trong LAN truy cập Web UI & API |

Sau khi khởi động thành công:
- **Đăng nhập cục bộ**: `http://localhost:8000/login`
- **Truy cập từ máy khác trong LAN**: `http://192.168.1.50:8000/login` *(thay bằng IP LAN thực tế của máy chủ)*
- **Tài liệu API tương tác (Swagger UI)**: `http://192.168.1.50:8000/docs`
- **Log vận hành**: `logs\server.out.log` và `logs\server.err.log`

---

## Bảng cấu hình biến môi trường (`.env`)

Các biến dưới đây khớp trực tiếp với [`.env.example`](.env.example):

| Nhóm | Biến môi trường | Mặc định trong `.env.example` | Mô tả |
|---|---|---|---|
| **Ứng dụng & Mạng** | `APP_NAME` | `Hik Access System` | Tên hiển thị của ứng dụng / Swagger UI |
| | `APP_ENV` | `development` | Môi trường chạy (`development` / `production`) |
| | `HOST` | `0.0.0.0` | Địa chỉ lắng nghe (`0.0.0.0` để cho phép truy cập từ LAN) |
| | `PORT` | `8000` | Cổng HTTP của máy chủ web |
| **Cơ sở dữ liệu** | `DATABASE_URL` | `sqlite+aiosqlite:///./hikaccess.db` | Chuỗi kết nối DB (`sqlite+aiosqlite` cho Windows Native hoặc `postgresql+asyncpg` cho PostgreSQL) |
| **Bảo mật & Mã hóa** | `SECRET_KEY` | `change-this-to-a-random-64-char-secret-key` | Khóa bí mật ký JWT và dẫn xuất khóa Fernet mặc định (**bắt buộc thay bằng chuỗi random 64 hex**) |
| | `ENCRYPTION_KEY` | *(rỗng)* | Khóa Fernet riêng để mã hóa mật khẩu thiết bị & SQL Server trong DB (để trống sẽ tự dẫn xuất từ `SECRET_KEY`) |
| | `ALGORITHM` | `HS256` | Thuật toán ký JWT |
| | `ACCESS_TOKEN_EXPIRE_MINUTES` | `480` | Thời hạn phiên đăng nhập (phút, mặc định 8 giờ) |
| | `COOKIE_SECURE` | `false` | Đặt `true` khi chạy sau Reverse Proxy HTTPS/TLS |
| **Chống Brute-Force** | `LOGIN_RATE_LIMIT_MAX_ATTEMPTS` | `10` | Số lần đăng nhập sai tối đa theo IP trong cửa sổ thời gian |
| | `LOGIN_RATE_LIMIT_WINDOW_SECONDS` | `300` | Cửa sổ đếm rate limit (giây, mặc định 5 phút) |
| **Múi giờ** | `TIMEZONE` | `UTC` | Múi giờ hệ thống (khuyến nghị `Asia/Ho_Chi_Minh` tại Việt Nam) |
| **Admin khởi tạo** | `DEFAULT_ADMIN_USERNAME` | `admin` | Tên đăng nhập Admin tạo tự động **chỉ khi bảng `users` trống** |
| | `DEFAULT_ADMIN_PASSWORD` | `changeme-on-first-login` | Mật khẩu khởi tạo Admin (nên đổi ngay trước lần chạy đầu) |
| **Seed thiết bị nội bộ** | `FACTORY_SEED_FILE` | `config/factory_seed.local.json` | Đường dẫn file JSON danh mục khu vực/thiết bị/cửa nội bộ (đã gitignore) |
| **Third-Party SQL Server** | `SQL_SERVER_DEFAULT_HOST` | `127.0.0.1` | IP/Host mặc định của máy chủ SQL Server đích |
| | `SQL_SERVER_DEFAULT_PORT` | `1433` | Cổng TCP của SQL Server |
| | `SQL_SERVER_DEFAULT_DATABASE` | `AccessControlDB` | Tên cơ sở dữ liệu SQL Server mặc định |
| | `SQL_SERVER_DEFAULT_USERNAME` | *(rỗng)* | Tài khoản SQL Server mặc định |
| | `SQL_SERVER_DEFAULT_PASSWORD` | *(rỗng)* | Mật khẩu SQL Server mặc định (lưu vào DB sẽ tự mã hóa Fernet) |
| | `SQL_SERVER_DEFAULT_SCHEMA` | `dbo` | Schema đích mặc định |
| | `SQL_SERVER_DEFAULT_TABLE` | `access_events_log` | Tên bảng đích mặc định |
| **Bảo mật Webhook** | `WEBHOOK_ALLOWED_DEVICE_IPS_ONLY` | `true` | Khi `true`, chỉ chấp nhận webhook từ IP khớp thiết bị đang active trong DB (hoặc có `X-Webhook-Token` hợp lệ) |
| | `WEBHOOK_SECRET` | *(rỗng)* | Mã bí mật tùy chọn gửi qua header `X-Webhook-Token` |
| **Sao lưu** | `BACKUP_DIR` | `backups` | Thư mục lưu trữ file backup `.zip` |
| | `BACKUP_RETENTION_COUNT` | `14` | Số bản sao lưu tự động tối đa được giữ lại |
| **Fallback 1 thiết bị (tùy chọn)** | `DEVICE_HOST`, `DEVICE_PORT`, `DEVICE_USERNAME`, `DEVICE_PASSWORD`, `DEVICE_SERIAL`, `DEVICE_SECRET`, `DEVICE_USE_HTTPS` | *(rỗng / `80` / `admin` / `false`)* | Cấu hình dự phòng cho các endpoint legacy 1 thiết bị (`DEVICE_SECRET` dùng cho chữ ký HMAC webhook nếu bật) |
| **AI / LLM (tùy chọn)** | `AI_ENABLED`, `AI_PROVIDER`, `AI_DEFAULT_MODEL`, `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `LOCAL_LLM_BASE_URL`, `LOCAL_LLM_MODEL`, `AZURE_OPENAI_*` | `AI_ENABLED=false` | Tắt mặc định; chỉ cần cấu hình nếu muốn sử dụng module trợ lý AI |

---

## Tóm tắt Bảo mật & Kiểm thử

- **Mã hóa dữ liệu nhạy cảm**: Mật khẩu thiết bị Hikvision và SQL Server được mã hóa at-rest bằng **Fernet (`enc:...`)**; hệ thống tự động mã hóa dữ liệu plaintext cũ khi khởi động. API không bao giờ trả về mật khẩu hay raw biometric `template_data`.
- **Kiểm soát truy cập**: Hỗ trợ 3 vai trò `ADMIN` (toàn quyền cấu hình, điều khiển cửa, backup, API Key), `HR` (quản lý nhân sự, thẻ/vân tay, đồng bộ nhân sự), `VIEWER` (chỉ xem).
- **Chống tấn công web**: Bảo vệ CSRF double-submit cookie cho trình duyệt, Rate Limiting chống dò mật khẩu (`429 Too Many Requests`), Security Headers (`nosniff`, `SAMEORIGIN`, `Referrer-Policy`), kiểm tra Magic Bytes ảnh upload và chống Zip Slip / Path Traversal khi sao lưu/khôi phục.
- **Chạy kiểm thử tự động**:

```powershell
# Chạy riêng bộ kiểm thử bảo mật & chống rò rỉ thông tin nhạy cảm
.\venv\Scripts\python.exe -m pytest tests/test_security_hardening.py -v

# Chạy toàn bộ test suite
.\venv\Scripts\python.exe -m pytest -v
```

---

## Tài liệu chuyên sâu

| Tài liệu | Nội dung chính |
|---|---|
| [Chỉ mục tài liệu (`docs/README.md`)](docs/README.md) | Tổng quan bộ tài liệu kỹ thuật của dự án |
| [Hướng dẫn Tích hợp API (`docs/API_INTEGRATION.md`)](docs/API_INTEGRATION.md) | Đặc tả REST API cho ERP/HRM qua mạng LAN (`X-API-Key`, `provision-person`, `revoke-person`, `sync-devices`, `sync-members-from-devices`) kèm ví dụ code **C#**, **Python**, **curl** |
| [Vận hành & Bảo mật (`docs/OPERATIONS_AND_SECURITY.md`)](docs/OPERATIONS_AND_SECURITY.md) | Cấu hình `factory_seed.local.json`, Backup & Restore, đồng bộ SQL Server, cài đặt USB Bridge `DS-K1F820-F`, xử lý lỗi (`401 Circuit Breaker`, `deployExceedMax`, Firewall LAN) và kiến trúc bảo mật |
