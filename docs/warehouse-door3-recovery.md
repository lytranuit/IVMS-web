# Đối soát cửa 3 Kho thành phẩm

## Phạm vi

Chỉ xử lý A.MF2.F1.8, DS-K2604T, 192.168.40.28, cửa 3 R.MF2.F1.27.
Đối chiếu sê-ri theo danh mục production trước khi đọc. Dùng giờ Việt Nam UTC+07,
khoảng từ 00:00 ngày 21/12/2026 đến mốc chốt được duyệt, không gồm mốc cuối.
Tách phần trước và sau 10:41:59 ngày 22/12 để duyệt đúng khoảng.

## Xem trước

1. Trong tiến trình quản trị được duyệt, đọc AcsEvent theo từng khoảng nhỏ với
   cùng searchID trong một lần phân trang. So số trang, số dòng và serialNo
   duy nhất với totalMatches. Dừng nếu lỗi, thiếu trang hoặc thời gian sai.
2. Đọc Person trên production. Xác minh duy nhất mã gốc hoặc biến thể có số 0
   đầu, trạng thái active, hiệu lực tại lúc quét và tư cách theo lịch sử nhân sự.
   Nếu thiếu lịch sử, mã mơ hồ hoặc không khớp thì chuyển kiểm tra riêng.
3. Đọc khóa ID và datetime từ NHANSU.dbo.a_hik và từ access_events trên mọi
   thiết bị. Dùng cùng cách chuẩn hóa Person, cùng giây địa phương. Tách serialNo
   của bộ đích từ event_id. Tra thêm theo tên máy nếu device_id từng thay đổi.
4. Gọi tools.preview_warehouse_events.preview trong bộ nhớ với các tập trên.
   Hàm chỉ trả số đếm, không có chế độ ghi. Chỉ xét major 5 minor 38 cửa 3.
   Đối chiếu lại danh sách ứng viên riêng trong môi trường quản trị. Không xuất
   mã nhân sự, thẻ hay dữ liệu xác thực ra log. Không coi số đếm là lệnh ghi.

## Điều kiện áp dụng

### Cập nhật trên máy chủ bằng PowerShell

Chỉ thao tác tại thư mục cài đặt thực trên máy chủ đã xác minh chạy bằng
start-native.ps1. Kiểm tra git remote get-url origin trỏ tới lytranuit/IVMS-web,
nhánh main sạch và PID trong logs/server.pid thuộc đúng tiến trình uvicorn hoặc
tiến trình cha quản lý nó. Nếu dùng dịch vụ khác thì dùng quy trình của dịch vụ đó.
Script dừng có thể buộc tắt tiến trình sau khi chờ. Không chạy khi chưa có
cửa sổ bảo trì, bản sao lưu và phê duyệt tác động nhận tự động các cửa khác.

```powershell
$old = git rev-parse HEAD
$fix = 'ddfc0d7c4abbbee014a7672a9e63c285c5439cd0'
if ((git branch --show-current) -ne 'main' -or (git status --porcelain)) { throw 'Check branch and changes' }
git fetch origin main
if ($LASTEXITCODE -ne 0 -or (git rev-parse FETCH_HEAD) -ne $fix) { throw 'Review remote revision' }
if ($old -ne (git rev-parse "$fix^")) { throw 'Review intervening changes' }
git diff --stat $old $fix
Get-Content .\logs\server.pid
Get-NetTCPConnection -LocalPort 8000 -State Listen
```

Ghi lại $old ngoài phiên PowerShell. Sau khi kiểm tra thủ công các điều kiện trên,
chạy tiếp trong cùng phiên, dừng nếu có lỗi.

```powershell
& .\stop-native.ps1
if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) { throw 'Listener still active' }
git merge --ff-only $fix
if ($LASTEXITCODE -ne 0 -or (git rev-parse HEAD) -ne $fix) { throw 'Verify deployment' }
& .\start-native.ps1
Get-Content .\logs\server.out.log -Tail 30
```

Kiểm tra Health, Events và SQL theo mục cuối. Để lùi phiên bản khi cần,
xác nhận thư mục sạch, dừng đúng tiến trình như trên, chạy
`git switch --detach $old`, kiểm tra HEAD rồi chạy `.\start-native.ps1`.
Ghi nhận trạng thái detached và chỉ quay lại main khi đã duyệt triển khai lại.

Không dùng nút Sync hay API sync theo thiết bị vì bao gồm cửa 2. Bộ đọc mới
dùng chung cho AlertStream và polling. Khi triển khai, luồng tự động có thể
ghi tiếp các cửa khác, kể cả khi poller tự đọc bù sau khởi động. Khi chưa được
duyệt phạm vi này, giữ bản sửa ngoài dịch vụ đang chạy. Chạy đối soát tách biệt
không khởi động scheduler. Không dùng bản sao DB cục bộ làm nguồn production.

Sau phê duyệt, quản trị viên cần có bản sao nhất quán DB ứng dụng gồm WAL,
điểm phục hồi SQL, phiên bản ứng dụng cũ và xác nhận khả năng phục hồi.
Phải có tác vụ nội bộ được duyệt giới hạn cửa trước khi ghi. Trong khóa ghi
của ứng dụng, đọc lại các khóa và tư cách, chỉ chuyển các ứng viên đã duyệt
cho event_service.ingest_raw_events_batch theo lô nhỏ. Xác minh serialNo,
door_no, ACCESS_GRANTED và số dòng trong giao dịch trước khi commit. Ghi audit
mã lô, phạm vi, số đếm và thời gian. Không gọi sync toàn cục. Để hàng đợi chuẩn
xử lý với kiểm tra ID + datetime, xác minh ràng buộc duy nhất và không có
tiến trình ghi cạnh tranh trước khi bắt đầu. Dừng nếu có xung đột.

## Xác minh và hoàn tác

Sau mỗi lô, so lại hai nguồn theo khóa và kiểm tra cửa 2 không bị tác vụ chạm tới.
Chạy lại xem trước phải còn 0 ứng viên đã xử lý. Kiểm tra lần quét mới độc lập
trên máy, Events và SQL sau ít nhất một chu kỳ đối soát 300 giây. Kiểm tra
nhật ký lỗi và số chờ. Không suy ra kết quả từ trạng thái Online.

Khi có sai lệch, rollback giao dịch chưa commit và ngừng lô kế tiếp. Nếu đã
triển khai, dùng phiên bản ứng dụng trước đó theo quy trình vận hành được duyệt.
Giao dịch SQL đã ghi không tự hoàn tác theo DB web. Khoanh vùng bằng audit và
điểm phục hồi, xin duyệt xử lý riêng, không xóa, ghi đè hoặc restore toàn hệ thống.
