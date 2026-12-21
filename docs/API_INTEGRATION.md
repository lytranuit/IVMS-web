# Hướng dẫn Tích hợp REST API (LAN / ERP / HRM)

Tài liệu này mô tả chi tiết các REST API của **iVMS-Web** để các hệ thống nội bộ (`.NET / C#`, `Python`, ERP, HRM, phần mềm nhân sự...) tự động cấp quyền cửa, thu hồi quyền khi nhân sự nghỉ việc và tra cứu danh mục nhóm cửa / nhân sự qua mạng LAN.

> **Lưu ý về địa chỉ mẫu**: Toàn bộ ví dụ dưới đây sử dụng IP máy chủ giả lập `http://192.168.1.50:8000` và API Key mẫu `hik_example_key_replace_with_real_token`. Hãy thay bằng IP LAN thực tế và API Key được cấp trong hệ thống của bạn.
>
> Bạn cũng có thể thử trực tiếp mọi endpoint qua Swagger UI tại `http://192.168.1.50:8000/docs`.

---

## 1. Xác thực & Tạo API Key

Hệ thống hỗ trợ 2 cơ chế xác thực cho REST API:
1. **`X-API-Key` (Khuyến nghị cho tích hợp server-to-server / ERP / HRM)**: Không hết hạn theo phiên, không cần đăng nhập lại, tự động miễn kiểm tra CSRF.
2. **Bearer JWT** (`Authorization: Bearer <jwt_token>`): Lấy qua `POST /api/v1/auth/login`, hết hạn theo `ACCESS_TOKEN_EXPIRE_MINUTES` (mặc định 480 phút).

### Cách tạo API Key
- **Qua Web UI** (quyền `ADMIN`): Truy cập `http://192.168.1.50:8000/api-integration` → mục **API Keys** → nhập tên (ví dụ `HRM-Sync-Service`), chọn vai trò (`ADMIN` hoặc `HR`) → nhấn **Tạo Key**.
- **Hoặc qua API** (cần tài khoản `ADMIN`):
  - `POST /api/v1/integrations/api-keys` với body `{"name": "HRM-Sync-Service", "role": "ADMIN"}`
  - Quản lý key: `GET /api/v1/integrations/api-keys`, `POST /api/v1/integrations/api-keys/{key_id}/toggle`, `DELETE /api/v1/integrations/api-keys/{key_id}`.

> **Quan trọng**: Chuỗi key đầy đủ (bắt đầu bằng tiền tố `hik_`) chỉ hiển thị **duy nhất 1 lần** ngay lúc tạo. Trong cơ sở dữ liệu hệ thống chỉ lưu mã băm `SHA-256`.

### Cách truyền header xác thực
Truyền một trong hai header sau trong mọi request API:

```http
X-API-Key: hik_example_key_replace_with_real_token
```

*(Hoặc `Authorization: Bearer hik_example_key_replace_with_real_token`)*

---

## 2. Danh mục Endpoint Tích hợp Chính

### 2.1. Cấp quyền nhân sự 1 lệnh — `POST /api/v1/integrations/provision-person`
**Vai trò yêu cầu**: `ADMIN` hoặc `HR`

Endpoint *all-in-one* thực hiện trọn gói trong 1 lời gọi:
1. Tự động tìm hoặc tạo mới phòng ban (`folder_id` hoặc `folder_name`).
2. Tạo mới hoặc cập nhật thông tin nhân sự theo `employee_no` (upsert).
3. Gắn thêm thẻ từ (`cards`), mẫu vân tay (`fingerprints`), ảnh khuôn mặt (`face_base64`).
4. Ánh xạ và gán nhóm quyền cửa theo **`access_group_ids`**, **`access_group_names`** và/hoặc **`door_codes`**.
5. Tự động đồng bộ nhân sự, thẻ, vân tay, khuôn mặt và quyền cửa xuống các bộ điều khiển Hikvision liên quan (`sync_to_devices: true`).

#### Request Body
```json
{
  "employee_no": "NV00125",
  "full_name": "Nguyen Van A",
  "folder_name": "Phong Ky Thuat",
  "gender": "male",
  "phone": "0901234567",
  "email": "nguyenvana@example.com",
  "status": "active",
  "pin": "123456",
  "note": "Cap quyen tu HRM",
  "cards": [
    "0012345678",
    { "card_no": "0087654321", "card_type": "normalCard", "note": "The phu" }
  ],
  "fingerprints": [
    { "finger_no": 1, "finger_type": "normalFP", "template_data": "<base64_template>", "quality": 90 }
  ],
  "face_base64": null,
  "validity_start": "2026-01-01T00:00:00",
  "validity_end": "2030-12-31T23:59:59",
  "access_group_ids": [1, 2],
  "access_group_names": ["Main Entrance"],
  "door_codes": ["DOOR.01", "DOOR.03"],
  "replace_existing_groups": false,
  "sync_to_devices": true
}
```

| Trường | Kiểu | Bắt buộc | Mô tả |
|---|---|---|---|
| `employee_no` | `string` (≤ 32 ký tự) | Có | Mã nhân viên duy nhất (khóa chính đồng bộ với thiết bị Hikvision) |
| `full_name` | `string` | Có | Họ và tên nhân sự |
| `folder_id` / `folder_name` | `int` / `string` | Không | ID phòng ban hoặc tên phòng ban (tự tạo nếu `folder_name` chưa tồn tại) |
| `status` | `string` | Không | Mặc định `"active"` (`"active"` / `"inactive"`) |
| `cards` | `list[str \| object]` | Không | Danh sách mã thẻ từ cần thêm (tự bỏ qua nếu thẻ đã thuộc đúng nhân sự này; báo lỗi `400` nếu thẻ thuộc nhân sự khác) |
| `fingerprints` | `list[object]` | Không | Danh sách mẫu vân tay (`finger_no` 1..10, `template_data` Base64) |
| `face_base64` | `string` | Không | Ảnh khuôn mặt dạng Base64 (hỗ trợ JPEG/PNG/WEBP, kiểm tra Magic Bytes) |
| `validity_start` / `validity_end` | `ISO 8601 string` | Không | Thời hạn hiệu lực thẻ/tài khoản |
| `access_group_ids` | `list[int]` | Không | Danh sách ID nhóm quyền cửa |
| `access_group_names` | `list[string]` | Không | Danh sách tên nhóm quyền (không phân biệt hoa/thường) |
| `door_codes` | `list[string]` | Không | Danh sách mã cửa (ví dụ `["DOOR.01"]`) để tự tra cứu nhóm cửa chứa mã đó |
| `replace_existing_groups` | `bool` | Không | `false` (mặc định): cộng thêm nhóm mới; `true`: thay thế toàn bộ nhóm cũ của nhân sự |
| `sync_to_devices` | `bool` | Không | `true` (mặc định): đẩy ngay xuống các thiết bị AC liên quan |

#### Response (`200 OK`)
```json
{
  "ok": true,
  "created": true,
  "person": {
    "id": 42,
    "employee_no": "NV00125",
    "full_name": "Nguyen Van A",
    "folder_id": 3,
    "folder_name": "Phong Ky Thuat",
    "status": "active",
    "cards": [{ "id": 88, "card_no": "0012345678", "card_type": "normalCard", "note": null }],
    "fingerprints": [],
    "fingerprint_count": 0,
    "groups": [{ "id": 1, "name": "Main Entrance" }]
  },
  "folder": { "id": 3, "name": "Phong Ky Thuat" },
  "cards_added": ["0012345678"],
  "fingerprints_added": 0,
  "assigned_groups": [{ "id": 1, "name": "Main Entrance" }],
  "groups_delta": { "added": 1, "removed": 0, "group_ids": [1] },
  "unmatched_group_names": [],
  "unmatched_door_codes": [],
  "sync": {
    "ok": true,
    "employee_no": "NV00125",
    "message": "Đã đồng bộ 2/2 thiết bị thành công"
  }
}
```

---

### 2.2. Thu hồi quyền nhân sự (Nghỉ việc / Khóa thẻ) — `POST /api/v1/integrations/revoke-person`
**Vai trò yêu cầu**: `ADMIN` hoặc `HR`

Thu hồi nhanh toàn bộ quyền ra vào của nhân sự khi nghỉ việc hoặc khóa khẩn cấp.

#### Request Body
```json
{
  "employee_no": "NV00125",
  "deactivate_person": true,
  "remove_from_groups": true,
  "delete_on_devices": true,
  "device_ids": null
}
```

| Trường | Kiểu | Mặc định | Mô tả |
|---|---|---|---|
| `employee_no` | `string` | `null` | Mã nhân viên (truyền `employee_no` hoặc `person_id`) |
| `person_id` | `int` | `null` | ID nội bộ của nhân sự trong iVMS-Web |
| `deactivate_person` | `bool` | `true` | Chuyển `status` nhân sự sang `inactive` |
| `remove_from_groups` | `bool` | `true` | Gỡ nhân sự khỏi mọi Access Group |
| `delete_on_devices` | `bool` | `true` | Xóa `UserInfo`/thẻ/vân tay của nhân sự trên các thiết bị Hikvision |
| `device_ids` | `list[int]` | `null` | Nếu truyền, chỉ xóa trên danh sách ID thiết bị chỉ định; để `null` sẽ xử lý toàn bộ thiết bị mà nhân sự từng thuộc về |

---

### 2.3. Áp dụng Delta phân quyền cửa từ hệ thống Trình ký / ChangeRequest — `POST /api/v1/integrations/apply-access-changes`
**Vai trò yêu cầu**: `ADMIN` hoặc `HR` (hỗ trợ `X-API-Key` miễn CSRF)

Endpoint tích hợp chuyên dụng cho hệ thống trình ký điện tử / phê duyệt phiếu thay đổi quyền cửa (`ChangeRequest`). Trong **1 lời gọi duy nhất**, hệ thống:
1. Chuẩn hóa `employee_no` (tự động khớp `7` ↔ `00000007`), tự tạo nhân sự mới khi `grant: true` và `auto_create_person: true`, hoặc bỏ qua an toàn khi `grant: false` cho nhân sự chưa tồn tại (idempotent 100%).
2. Tra cứu Access Group theo thứ tự ưu tiên `access_group_id` → `stt` (`[STT N ...]`) → `access_group_name`.
3. Cập nhật **delta** thành viên (`grant: true` thêm vào nhóm, `grant: false` gỡ khỏi nhóm) mà **không ghi đè** các thành viên khác.
4. Khi `sync_to_devices: true`, **chỉ đẩy/thu hồi đúng các `(nhân sự, thiết bị)` bị ảnh hưởng** với quyền cửa hợp (`union`) từ toàn bộ Access Group đang hoạt động — không đẩy lại hàng trăm thành viên không đổi khác! Chạy tuần tự trên từng mạch điều khiển và song song tối đa 6 mạch khác nhau.

#### Request Body
```json
{
  "request_ref": "CR-2026-0042",
  "sync_to_devices": true,
  "auto_create_person": true,
  "changes": [
    {
      "employee_no": "7",
      "full_name": "Nguyen Van A",
      "stt": 1,
      "access_group_id": null,
      "access_group_name": null,
      "grant": true
    },
    {
      "employee_no": "00000462",
      "full_name": "Tran Thi B",
      "stt": 2,
      "grant": false
    }
  ]
}
```

#### Response (`200 OK`)
```json
{
  "ok": true,
  "request_ref": "CR-2026-0042",
  "summary": {
    "total_changes": 2,
    "persons_created": 0,
    "memberships_added": 1,
    "memberships_removed": 1,
    "memberships_unchanged": 0,
    "devices_targeted": 1,
    "device_ops_succeeded": 2,
    "device_ops_failed": 0
  },
  "changes": [
    {
      "employee_no_input": "7",
      "employee_no": "00000007",
      "person_id": 1,
      "person_created": false,
      "access_group_id": 1,
      "access_group_name": "Main Entrance",
      "stt": 1,
      "grant": true,
      "action": "added",
      "membership_changed": true
    }
  ],
  "device_results": [
    {
      "employee_no": "00000007",
      "person_id": 1,
      "device_id": 13,
      "device_name": "AC.CTRL.1",
      "operation": "upsert_rights",
      "doors": [1, 2],
      "ok": true,
      "message": "OK"
    }
  ],
  "message": "Đã áp dụng 2 thay đổi, đồng bộ 2/2 tác vụ thiết bị thành công"
}
```

> **Kiểm tra trạng thái phía client**: Kiểm tra `ok === true` (`device_ops_failed === 0`). Nếu có thiết bị tạm thời offline (`ok === false`), client có thể retry nguyên request cũ — hệ thống tự động đẩy lại đúng các thiết bị bị ảnh hưởng một cách **idempotent**.

---

### 2.4. Đồng bộ riêng 1 nhân sự xuống thiết bị — `POST /api/v1/persons/{id}/sync-devices`
**Vai trò yêu cầu**: `ADMIN` hoặc `HR`

*(Alias tương đương: `POST /api/v1/persons/{id}/sync`)*

Đẩy lại thông tin nhân sự (UserInfo, thẻ từ, đa vân tay slots `1..10`, ảnh khuôn mặt và quyền cửa theo các Access Group hiện tại) xuống thiết bị phần cứng.

#### Request Body (tùy chọn — có thể gửi `{}`)
```json
{
  "device_ids": [1, 2],
  "revoke_device_ids": [5]
}
```
- `device_ids`: Chỉ định đẩy lên danh sách thiết bị cụ thể (bỏ trống sẽ tự tính toàn bộ thiết bị thuộc các Access Group của nhân sự).
- `revoke_device_ids`: Danh sách thiết bị cần chủ động thu hồi quyền của nhân sự này.

---

### 2.4. Đọc danh mục Nhóm cửa — `GET /api/v1/access-groups`
**Vai trò yêu cầu**: `ADMIN`, `HR` hoặc `VIEWER`

Trả về danh sách toàn bộ Access Group từ SQLite DB (`< 50 ms`), kèm mã cửa, số lượng thành viên và trạng thái đồng bộ.

#### Response mẫu (`200 OK`)
```json
[
  {
    "id": 1,
    "name": "Main Entrance",
    "description": "Main Lobby Access",
    "is_active": true,
    "plan_template_no": 1,
    "schedule_template": "All-Day Authorized",
    "door_count": 2,
    "door_codes": ["DOOR.01", "DOOR.02"],
    "member_count": 120,
    "sync_status": "all_applied",
    "sync_status_label": "All applied",
    "last_applied_at": "2026-12-20T08:30:00+00:00",
    "last_apply_status": "success",
    "last_apply_message": "Applied 120 member(s) to 1 device(s)"
  }
]
```

> Xem chi tiết đầy đủ danh sách cửa và danh sách thành viên của 1 nhóm: `GET /api/v1/access-groups/{group_id}`.

---

### 2.5. Đọc danh sách Nhân sự kèm Nhóm quyền — `GET /api/v1/persons`
**Vai trò yêu cầu**: `ADMIN`, `HR` hoặc `VIEWER`

Ví dụ lấy tối đa 500 nhân sự mỗi trang:
```http
GET /api/v1/persons?page=1&per_page=500
```

#### Các tham số Query hỗ trợ
| Tham số | Kiểu | Mặc định | Mô tả |
|---|---|---|---|
| `page` | `int` | `1` | Số trang |
| `per_page` | `int` | `25` | Số bản ghi mỗi trang (hỗ trợ lớn, ví dụ `500`) |
| `q` | `string` | `null` | Tìm theo mã nhân viên, họ tên, số thẻ, điện thoại, email |
| `folder_id` | `int` | `null` | Lọc theo phòng ban (`0` = chưa phân loại) |
| `include_subfolders` | `bool` | `true` | Bao gồm cả phòng ban con |
| `group_id` | `int` | `null` | Lọc nhân sự thuộc 1 Access Group cụ thể |
| `credential` | `string` | `null` | Lọc theo định danh (`card`, `face`, `fingerprint`, `no_card`, ...) |
| `validity` | `string` | `null` | Lọc theo trạng thái hiệu lực (`expired`, `not_expired`) |
| `sort_by` / `sort_dir` | `string` | `id` / `desc` | Sắp xếp (`id`, `employee_no`, `full_name`; `asc` / `desc`) |

Mỗi phần tử trong `items` bao gồm đầy đủ `cards`, `fingerprints` (chỉ metadata, không lộ `template_data`), `groups` (`[{id, name}]`), `folder_name`, `sync_status` và `validity_status`.

---

### 2.6. Quét làm mới thành viên từ phần cứng — `POST /api/v1/access-groups/sync-members-from-devices`
**Vai trò yêu cầu**: `ADMIN`

Quét chỉ-đọc (`UserInfo` / `CardInfo` / `doorRight`) trực tiếp trên các bộ điều khiển Hikvision để cập nhật nhân sự, thẻ và đối chiếu gán thành viên vào các Access Group hiện có trong DB.

#### Request Body (tùy chọn — có thể gửi `{}`)
```json
{
  "device_ids": null,
  "include_ta_devices": false
}
```

#### Phân biệt rõ 2 chế độ đọc dữ liệu cho hệ thống tích hợp

| Chế độ | Endpoint | Độ trễ ước tính | Khi nào nên dùng |
|---|---|---|---|
| **1. Đọc nhanh từ DB (Khuyến nghị mặc định)** | `GET /api/v1/persons?page=1&per_page=500`<br>`GET /api/v1/access-groups` | **`< 50 ms`** | Tra cứu hiển thị UI ERP/HRM, báo cáo định kỳ, kiểm tra nhanh nhân sự đã thuộc nhóm nào chưa |
| **2. Quét đối chiếu trực tiếp từ thiết bị** | `POST /api/v1/access-groups/sync-members-from-devices` | **`10 – 25 giây`** *(tùy số bộ điều khiển online)* | Chỉ gọi theo lịch (ví dụ 1 lần/ngày hoặc nút "Đồng bộ từ phần cứng") khi có người chỉnh sửa trực tiếp trên thiết bị hoặc qua phần mềm iVMS-4200 desktop và cần kéo trạng thái mới nhất về DB trước khi gọi `GET` |

---

## 3. Mã lỗi HTTP thường gặp

| HTTP Status | Ý nghĩa | Cách xử lý phía client |
|---|---|---|
| `200` / `201` | Thành công | Kiểm tra thêm trường `ok` và `sync` (với `provision-person`) để biết thiết bị nào offline/lỗi |
| `400 Bad Request` | Dữ liệu đầu vào sai (thiếu `employee_no`, thẻ đã thuộc nhân sự khác, `access_group_id` không tồn tại) | Đọc trường `detail` để báo lỗi cho người dùng |
| `401 Unauthorized` | Thiếu hoặc sai `X-API-Key` / JWT hết hạn / Key đã bị tắt | Kiểm tra lại header `X-API-Key` và trạng thái Active trên `/api-integration` |
| `403 Forbidden` | API Key không đủ quyền (ví dụ key `VIEWER` gọi endpoint ghi) | Dùng API Key có vai trò `ADMIN` hoặc `HR` phù hợp |
| `404 Not Found` | Không tìm thấy `person_id` / `employee_no` / `group_id` | Kiểm tra lại định danh |
| `429 Too Many Requests` | Vượt ngưỡng giới hạn đăng nhập sai trên `/api/v1/auth/login` | Chờ theo header `Retry-After` (giây) |
| `502 Bad Gateway` | Lỗi giao tiếp phần cứng Hikvision khi điều khiển trực tiếp | Kiểm tra kết nối mạng tới thiết bị trên `/devices` |

---

## 4. Ví dụ mã nguồn thực tế

### 4.1. C# (`.NET 6/8 HttpClient`)

```csharp
using System;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;

public class IvmsWebClient
{
    private readonly HttpClient _http;

    public IvmsWebClient(string baseUrl, string apiKey)
    {
        _http = new HttpClient
        {
            BaseAddress = new Uri(baseUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(60)
        };
        _http.DefaultRequestHeaders.Add("X-API-Key", apiKey);
    }

    // 1. Cấp quyền nhân sự 1 lệnh và đồng bộ xuống bộ điều khiển cửa
    public async Task<JsonDocument> ProvisionPersonAsync()
    {
        var payload = new
        {
            employee_no = "NV00125",
            full_name = "Nguyen Van A",
            folder_name = "Phong Ky Thuat",
            cards = new[] { "0012345678" },
            access_group_names = new[] { "Main Entrance" },
            door_codes = new[] { "DOOR.01" },
            replace_existing_groups = false,
            sync_to_devices = true
        };

        var resp = await _http.PostAsJsonAsync("api/v1/integrations/provision-person", payload);
        resp.EnsureSuccessStatusCode();
        return await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync());
    }

    // 2. Thu hồi quyền khi nhân sự nghỉ việc
    public async Task<JsonDocument> RevokePersonAsync(string employeeNo)
    {
        var payload = new
        {
            employee_no = employeeNo,
            deactivate_person = true,
            remove_from_groups = true,
            delete_on_devices = true
        };

        var resp = await _http.PostAsJsonAsync("api/v1/integrations/revoke-person", payload);
        resp.EnsureSuccessStatusCode();
        return await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync());
    }

    // 3. Đọc nhanh danh mục nhân sự kèm nhóm quyền từ DB (<50ms)
    public async Task<string> GetPersonsAsync(int page = 1, int perPage = 500)
    {
        var resp = await _http.GetAsync($"api/v1/persons?page={page}&per_page={perPage}");
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }

    // 4. Đọc nhanh danh mục nhóm cửa (<50ms)
    public async Task<string> GetAccessGroupsAsync()
    {
        var resp = await _http.GetAsync("api/v1/access-groups");
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }
}

// Sử dụng:
// var client = new IvmsWebClient("http://192.168.1.50:8000", "hik_example_key_replace_with_real_token");
// var result = await client.ProvisionPersonAsync();
```

### 4.2. Python (`requests`)

```python
import requests

BASE_URL = "http://192.168.1.50:8000"
HEADERS = {
    "X-API-Key": "hik_example_key_replace_with_real_token",
    "Content-Type": "application/json",
}

# 1. Cấp quyền 1 lệnh (Upsert nhân sự + Thẻ + Gán nhóm + Sync thiết bị)
provision_payload = {
    "employee_no": "NV00125",
    "full_name": "Nguyen Van A",
    "folder_name": "Phong Ky Thuat",
    "cards": ["0012345678"],
    "access_group_names": ["Main Entrance"],
    "door_codes": ["DOOR.01"],
    "replace_existing_groups": False,
    "sync_to_devices": True,
}
r = requests.post(
    f"{BASE_URL}/api/v1/integrations/provision-person",
    json=provision_payload,
    headers=HEADERS,
    timeout=60,
)
r.raise_for_status()
data = r.json()
person_id = data["person"]["id"]
print("Provisioned:", data["ok"], "person_id:", person_id)

# 2. Đồng bộ riêng 1 nhân sự khi cần đẩy lại xuống thiết bị
r_sync = requests.post(
    f"{BASE_URL}/api/v1/persons/{person_id}/sync-devices",
    json={},
    headers=HEADERS,
    timeout=60,
)
r_sync.raise_for_status()
print("Sync result:", r_sync.json())

# 3. Đọc danh mục nhóm cửa & toàn bộ nhân sự (chế độ đọc nhanh DB <50ms)
groups = requests.get(f"{BASE_URL}/api/v1/access-groups", headers=HEADERS, timeout=15).json()
persons = requests.get(
    f"{BASE_URL}/api/v1/persons",
    params={"page": 1, "per_page": 500},
    headers=HEADERS,
    timeout=15,
).json()
print(f"Groups: {len(groups)}, Persons total: {persons['total']}")

# 4. (Tùy chọn) Quét làm mới thành viên trực tiếp từ phần cứng (10-25s)
r_hw = requests.post(
    f"{BASE_URL}/api/v1/access-groups/sync-members-from-devices",
    json={"include_ta_devices": False},
    headers=HEADERS,
    timeout=90,
)
r_hw.raise_for_status()
print("Hardware sync summary:", r_hw.json().get("summary"))

# 5. Thu hồi quyền khi nhân sự nghỉ việc
r_rev = requests.post(
    f"{BASE_URL}/api/v1/integrations/revoke-person",
    json={
        "employee_no": "NV00125",
        "deactivate_person": True,
        "remove_from_groups": True,
        "delete_on_devices": True,
    },
    headers=HEADERS,
    timeout=60,
)
r_rev.raise_for_status()
print("Revoked:", r_rev.json())
```

### 4.3. `curl`

```bash
# 1. Lấy danh sách nhóm cửa (đọc nhanh DB <50ms)
curl -s -H "X-API-Key: hik_example_key_replace_with_real_token" \
  "http://192.168.1.50:8000/api/v1/access-groups"

# 2. Lấy danh sách nhân sự kèm nhóm quyền (tối đa 500 bản ghi/trang)
curl -s -H "X-API-Key: hik_example_key_replace_with_real_token" \
  "http://192.168.1.50:8000/api/v1/persons?page=1&per_page=500"

# 3. Cấp quyền 1 lệnh cho nhân sự mới
curl -s -X POST "http://192.168.1.50:8000/api/v1/integrations/provision-person" \
  -H "X-API-Key: hik_example_key_replace_with_real_token" \
  -H "Content-Type: application/json" \
  -d '{
    "employee_no": "NV00125",
    "full_name": "Nguyen Van A",
    "folder_name": "Phong Ky Thuat",
    "cards": ["0012345678"],
    "access_group_names": ["Main Entrance"],
    "sync_to_devices": true
  }'

# 4. Đồng bộ riêng nhân sự ID 42 xuống thiết bị
curl -s -X POST "http://192.168.1.50:8000/api/v1/persons/42/sync-devices" \
  -H "X-API-Key: hik_example_key_replace_with_real_token" \
  -H "Content-Type: application/json" \
  -d '{}'

# 5. Quét làm mới thành viên từ phần cứng (10-25s)
curl -s -X POST "http://192.168.1.50:8000/api/v1/access-groups/sync-members-from-devices" \
  -H "X-API-Key: hik_example_key_replace_with_real_token" \
  -H "Content-Type: application/json" \
  -d '{"include_ta_devices": false}'

# 6. Thu hồi quyền khi nhân sự nghỉ việc
curl -s -X POST "http://192.168.1.50:8000/api/v1/integrations/revoke-person" \
  -H "X-API-Key: hik_example_key_replace_with_real_token" \
  -H "Content-Type: application/json" \
  -d '{
    "employee_no": "NV00125",
    "deactivate_person": true,
    "remove_from_groups": true,
    "delete_on_devices": true
  }'
```
