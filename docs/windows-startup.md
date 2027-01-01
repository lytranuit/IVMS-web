# Windows native · Khởi động trước đăng nhập và tự đồng bộ

Chỉ quản trị viên thực hiện trên máy chủ, trong Windows PowerShell **Run as administrator**. Git pull chỉ cập nhật mã. Không cần reboot để áp dụng. Dùng đúng thư mục cài đặt trên ổ cục bộ, chỉ cho quản trị viên tin cậy và SYSTEM sửa mã, venv, cấu hình và logs. Python phải dùng được dưới SYSTEM (ưu tiên cài cho mọi người dùng), không dùng ổ mạng ánh xạ theo tài khoản.

## 1. Xác định bản cài

Mở PowerShell tại thư mục repo đang phục vụ. Chạy từng khối, dừng khi có lỗi.

~~~powershell
$ErrorActionPreference = 'Stop'
$root = git rev-parse --show-toplevel
if ($LASTEXITCODE) { throw 'Sai thu muc' }
Set-Location -LiteralPath $root
git remote get-url origin
git status -sb
$before = git rev-parse HEAD
$before
$name = 'iVMS-Web-AutoStart'
Get-ScheduledTask | Where-Object {
  $_.TaskName -match 'ivms' -or ($_.Actions.Arguments -join ' ') -match 'start-native|app\.main:app'
} | Select-Object TaskPath,TaskName,State,@{n='Root';e={$_.Actions.WorkingDirectory}}
Get-CimInstance Win32_Service | Where-Object {
  "$($_.Name) $($_.DisplayName) $($_.PathName)" -match 'ivms|start-native|app\.main:app'
} | Select-Object Name,State,StartMode
$port = 8000 # thay theo PORT trong .env nếu đã đổi
Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq $port | Select-Object LocalAddress,OwningProcess
~~~

Xác nhận origin là lytranuit/IVMS-web, nhánh main sạch, thư mục trùng WorkingDirectory, đúng .env và DATABASE_URL. Ghi lại SHA trước cập nhật. Kiểm tra thêm Startup, Run, wrapper NSSM, Docker và lịch tên khác. Script chỉ nhận ra một số tên và lệnh phổ biến. Nếu đã có service hoặc bộ quản lý riêng, dùng duy nhất cơ chế đó để dừng và khởi động lại, kiểm tra Automatic và tài khoản, bỏ qua các lệnh native và đăng ký bên dưới. Nếu chưa rõ ai đang giữ cổng hoặc có nhiều cơ chế, dừng để xác minh.

## 2. Máy đang chạy native

Chờ các đợt ghi và đồng bộ thủ công kết thúc. Sao lưu ứng dụng bằng chức năng backup, lưu riêng .env, khóa, cấu hình và dữ liệu ở nơi bảo mật ngoài repo. Giữ bản sao venv hoặc danh sách phiên bản phụ thuộc. Nếu có task cũ, lưu XML trước khi cập nhật nó.

~~~powershell
$old = Get-ScheduledTask -TaskPath '\' -TaskName $name -ErrorAction SilentlyContinue
if ($old) {
  $xml = Join-Path $env:USERPROFILE ("ivms-" + (Get-Date -Format yyyyMMddHHmmss) + ".xml")
  Export-ScheduledTask -TaskPath '\' -TaskName $name | Out-File $xml -Encoding Unicode
  $xml
}
git pull --ff-only origin main
if ($LASTEXITCODE) { throw 'Pull failed' }
git rev-parse HEAD
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\stop-native.ps1
if ($LASTEXITCODE) { throw 'Stop failed' }
if (Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq $port) { throw 'Port busy' }
~~~

Không dùng stop nếu task đang khởi chạy. Script dừng có thể buộc đóng sau 3 giây. Khi đã dừng, sao lưu nguội SQLite kèm WAL/SHM nếu có hoặc dùng quy trình backup DB ngoài. Từ 5e804ca không cần đổi thư viện. Nếu nâng từ bản cũ có thay đổi requirements, cài theo lệnh pip dưới đây. Giữ nguyên .env, khóa, DB và tùy chọn Enable. Sang bước 4.

## 3. Chỉ máy cài mới hoàn toàn

Clone main vào thư mục được bảo vệ rồi chạy bước 1. Không dùng bước này khi mất đường dẫn DB hoặc thiếu .env của máy cũ.

~~~powershell
git pull --ff-only origin main
if ($LASTEXITCODE) { throw 'Pull failed' }
if ((Test-Path .env) -or (Test-Path venv) -or (Test-Path hikaccess.db)) { throw 'Check existing installation' }
python -m venv venv
if ($LASTEXITCODE) { throw 'venv failed' }
.\venv\Scripts\python.exe -m pip install -r requirements.txt
if ($LASTEXITCODE) { throw 'pip failed' }
Copy-Item .env.example .env
notepad.exe .env
~~~

Hoàn thiện SECRET_KEY ngẫu nhiên mạnh, DEFAULT_ADMIN_PASSWORD riêng, HOST, PORT và DATABASE_URL theo README trước khi chạy. Cấu hình thiết bị và SQL trong ứng dụng theo quyền được cấp. Bản cài trắng không có danh mục hoặc hàng chờ cũ.

## 4. Kích hoạt và chạy

Nếu chưa có cơ chế, quản trị viên chủ động chạy trình cài **có sẵn** một lần. Nếu đã có đúng task chuẩn, có thể chạy lại để cập nhật chính task đó và nhận thiết lập thử lại. Không chạy nếu đã chủ ý tắt hoặc tùy biến task. Lệnh đăng ký thay thế thiết lập task chuẩn cùng tên, không tạo lịch song song.

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\enable-autostart.ps1 -NoElevate -NoPause
if ($LASTEXITCODE) { throw 'Registration failed' }
~~~

Kiểm tra cả khi giữ nguyên task cũ. Phải thấy SYSTEM, BootTrigger trễ PT15S, LogonTrigger dự phòng, IgnoreNew và đúng đường dẫn. Bản cập nhật thử lại tối đa 3 lần cách nhau 1 phút nếu trình khởi chạy lỗi. Task không giám sát Python sau khi đã tách tiến trình.

~~~powershell
$t = Get-ScheduledTask -TaskPath '\' -TaskName $name
$t.Principal.UserId
$t.Triggers | Select-Object CimClass,Enabled,Delay
$t.Actions | Select-Object Execute,WorkingDirectory,Arguments
$t.Settings | Select-Object Enabled,MultipleInstances,RestartCount,RestartInterval
if ($t.State -ne 'Ready' -or $t.Actions.WorkingDirectory -ne $root) { throw 'Check task' }
Start-ScheduledTask -TaskPath '\' -TaskName $name
~~~

Chờ khoảng một phút. Nếu chỉ cần chạy tay khi chưa cài tự động, dùng **thay cho** Start-ScheduledTask lệnh powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\start-native.ps1.

## 5. Xác minh và xử lý lỗi

~~~powershell
Get-ScheduledTaskInfo -TaskPath '\' -TaskName $name | Select-Object LastRunTime,LastTaskResult
$owners = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq $port | Select-Object -ExpandProperty OwningProcess -Unique)
if ($owners.Count -ne 1) { throw 'Check listener count' }
Get-Process -Id $owners[0] | Select-Object Id,ProcessName,StartTime
Get-Content .\logs\server.pid
(Invoke-WebRequest "http://127.0.0.1:$port/login" -UseBasicParsing -TimeoutSec 10).StatusCode
Get-Content .\logs\server.err.log -Tail 40
~~~

Nếu HOST chỉ bind IP LAN, thay 127.0.0.1 bằng IP đó. Mong đợi LastTaskResult 0, PID khớp, HTTP 200. Python venv có thể có launcher cha. Ready là bình thường sau khi tách. Khi reboot thuận tiện, từ một máy khác kiểm tra /login **trước khi đăng nhập Windows trên máy chủ**, sau đó kiểm tra lại PID, giờ chạy và lịch sử task. Nếu lỗi xem thêm logs/server.out.log và TaskScheduler/Operational, kiểm tra quyền SYSTEM, Python, IP, cổng và khóa DB. Không gửi log chứa dữ liệu cá nhân. Không xóa PID hay tắt tiến trình lạ để ép chạy.

- Ứng dụng tự chạy AlertStream và kiểm tra sức khỏe AC sau khoảng 2 giây rồi chờ 60 giây giữa các vòng. Khi mạng trở lại, thiết bị active, online và không lỗi xác thực được đọc lại. Kiểm tra Events với lượt mới thực tế. Không thử sai mật khẩu khi có auth_error.
- Poll thường lần đầu nhìn lại tối đa 24 giờ tính từ lúc đọc, có thể giảm còn 2 giờ rồi 15 phút khi lỗi lặp. Fast-Poll cho thiết bị bận bắt đầu với 15 phút. Không đảm bảo bù hết nếu mất mạng lâu, máy ghi đè, hết giới hạn trang hoặc lỗi. Đối chiếu khoảng thiếu trước khi dùng đồng bộ AC thủ công đúng thiết bị (tối đa 744 giờ, có thể gồm nhiều cửa).
- Apply to Database → SQL Server phải có Enable nếu muốn tự đẩy. Khi SQL lên chậm, mỗi vòng thường thử lại tối đa 1.000 bản ghi đủ điều kiện, giữ lọc nhân sự và chống trùng. Xem số chờ, lỗi và đối chiếu đích. Hàng chờ còn trong DB nếu dùng lại đúng DB. Tiến độ Đồng bộ tất cả trong RAM mất khi tắt, sau đó lịch tự xử lý phần còn chờ khi Enable bật. Nút này áp dụng hàng chờ SQL toàn hệ thống, không lấy lịch sử AC.

## 6. Hoàn tác

Nếu vừa cài mới task, gỡ bằng lệnh dưới (không dừng Python). Nếu cập nhật task cũ, thay lệnh gỡ bằng khôi phục XML tin cậy đã lưu của chính task SYSTEM đó.

~~~powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\disable-autostart.ps1 -NoElevate -NoPause
# Chỉ khi cần phục hồi task cũ, thay cho lệnh gỡ:
# Register-ScheduledTask -TaskName $name -TaskPath '\' -Xml (Get-Content -Raw $xml) -Force
~~~

Để quay lại mã cũ, chờ hết tác vụ ghi, dừng bằng stop-native.ps1 như bước 2, xác nhận git status sạch, chạy git switch --detach $before với SHA đã ghi, kiểm tra tương thích DB và phụ thuộc rồi chạy lại bằng đúng cơ chế ban đầu. Không tự ghi đè DB có lượt mới. Khi cập nhật tiếp quay lại git switch main.
