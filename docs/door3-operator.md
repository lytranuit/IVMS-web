# Khôi phục riêng cửa 3 Kho thành phẩm

Gói ngoại tuyến chạy trong thư mục iVMS-Web Windows đã cài đặt. Không chứa cấu hình, mật khẩu, mã nhân sự hay lịch sử thật. Không chạy trên máy trạm. Công cụ không mở web, gọi Sync, chạy poller, cấp quyền hay tự khởi động lại dịch vụ.

## Phạm vi và điều kiện dừng

Chỉ A.MF2.F1.8, DS-K2604T, cửa 3 R.MF2.F1.27. Cố định 00:00 ngày 01/12/2026 đến hết 31/12/2026 giờ Việt Nam. Chia 31 ngày từ 00:00:00 đến 23:59:59. empty_days_controller liệt kê ngày không có lượt thành công của cả bộ. Đối chiếu thêm với SQL vì ngày trống chưa chứng minh mất lịch sử. Dừng nếu trang thiếu, serial lặp hoặc sai khoảng. AcsEvent dùng truy vấn tìm kiếm theo bộ, major 5 minor 38. Công cụ kiểm tra sê-ri và tên cửa trực tiếp bằng tài khoản đã cấu hình, dừng nếu HTTP cuối không thành công. Không thử lại nếu có dấu hiệu khóa hay sai mật khẩu. Đọc cả bộ để nhận ra va chạm nhưng không ghi cửa khác. Không dùng tổng số cũ làm chỉ tiêu. Chức năng Events > Đồng bộ từ thiết bị > Chọn tháng theo lịch ghi cho tất cả cửa của thiết bị đã chọn. Không dùng nút này để bù riêng cửa 3. Nếu máy đã xoay vòng lịch sử, chỉ đối soát được phần còn giữ.

Xác minh đúng repo lytranuit/IVMS-web, múi giờ UTC+07, cấu hình SQLite và SQL (database, schema dbo, table) theo hồ sơ vận hành. Đảm bảo SQL có ràng buộc duy nhất ID + datetime và không có tác nhân ghi cạnh tranh, kể cả iVMS cũ. Kiểm tra bản sao nhất quán SQLite gồm WAL, cấu hình và điểm phục hồi SQL theo quy trình nội bộ. Lưu bản sao ngoài repo trong vùng bảo mật. Xác nhận có thể phục hồi. Không tiếp tục nếu thiếu điều kiện này.

## Chuẩn bị mã mà không khởi động poller

Có thể chuẩn bị thư mục tách riêng bằng git worktree add --detach với SHA dưới đây và môi trường đã cấp trỏ tới DB thật. Không tạo DB mới, không sao chép bí mật vào gói. Không chạy app.main. Nếu cập nhật thư mục đang vận hành trực tiếp thì làm trong cửa sổ bảo trì sau khi kiểm tra cách khởi chạy, PID, log, tác vụ iVMS-Web-AutoStart và dừng đúng worker. Với cài đặt native hãy đối chiếu logs\server.pid với tiến trình quản lý uvicorn cổng 8000 trước khi dùng .\stop-native.ps1 vì script có thể buộc dừng. Không dùng script này cho cách triển khai khác.

PowerShell tại thư mục ứng dụng, kiểm tra thủ công remote và phiên bản cũ trước khi chạy. Lưu SHA cũ để hoàn tác. Không merge nếu có thay đổi khác chưa duyệt.

~~~powershell
$old = git rev-parse HEAD
$fix = 'b979165e76bcb4da6e10eec3a3fb353fba3508dc'
git fetch origin main
if ($LASTEXITCODE -ne 0 -or (git rev-parse FETCH_HEAD) -ne $fix) { throw 'Review remote' }
if ((git branch --show-current) -ne 'main' -or (git status --porcelain)) { throw 'Review working tree' }
if ($old -ne $fix) {
    if ($old -ne (git rev-parse "$fix^")) { throw 'Review intervening commits' }
    git merge --ff-only $fix
}
if ((git rev-parse HEAD) -ne $fix) { throw 'Wrong revision' }
~~~

Giải nén gói bên ngoài repo, xác minh SHA256 với người bàn giao. Chỉ chép tools\recover_door3.py vào thư mục tools của bản đã kiểm tra, không ghi đè tệp có sẵn. Không cần cài thêm thư viện. Chạy tests chỉ trên bản thử có SQLite giả, không chạy pytest trên server. Dùng PowerShell từ thư mục ứng dụng, điền theo hồ sơ vận hành, không truyền mật khẩu.

~~~powershell
$python = '.\venv\Scripts\python.exe'
$db = (Resolve-Path -LiteralPath '.\hikaccess.db').Path
$controller = Read-Host 'IP bo dieu khien da xac minh'
$sqlHost = Read-Host 'SQL host da xac minh'
$catalog = Read-Host 'Database da xac minh'
$table = Read-Host 'Bang dich da xac minh (khong kem dbo)'
$server = Read-Host 'Ten may chu da xac minh'
$opts = @('-B','-m','tools.recover_door3','--database',$db,'--server',$server,'--controller',$controller,'--sql-host',$sqlHost,'--sql-database',$catalog,'--sql-table',$table)
& $python @opts
if ($LASTEXITCODE -ne 0) { throw 'Stop and inspect' }
~~~

Nếu dùng đường dẫn DB khác, sửa biến $db cho trùng DATABASE_URL hiện hành. Mặc định SQLite chỉ đọc. Kết quả chỉ có số đếm và mã plan. door3_raw đếm lượt cửa 3, duplicate là lượt thừa cùng mã và giây. existing_sql gồm khóa đã có SQL chưa thấy web, existing_web là khóa hoặc serial có trên web và khóa có SQL. review_web cần kiểm tra bản ghi web đã có nhưng thiếu SQL. review_identity gồm thiếu hoặc trùng mã, thiếu serial hay va chạm cửa khác. review_validity gồm người không active, thiếu một trong hai mốc hiệu lực hoặc ngoài thời hạn. Không bù tự động những nhóm này. candidate chỉ gồm khóa còn thiếu cả hai nơi, có Person khớp duy nhất sau chuẩn hóa số 0 đầu và đủ thời hạn. Đối chiếu độc lập lịch sử nhân sự và thời hạn tại lần quét trên hệ thống được phép. Trạng thái hiện tại không chứng minh lịch sử. Nếu có trường hợp chưa xác minh trong candidate, dừng cả lô, không xác nhận thay.

## Ghi có kiểm soát

Chỉ chạy khi được duyệt và đã cô lập toàn bộ worker ghi, kể cả tác vụ tự khởi động. Kiểm tra tiến trình và listener thực tế. Kiểm tra loopback của công cụ không thay thế thao tác này. Chạy lại preview trong thời gian bảo trì. Nếu kế hoạch thay đổi, phê duyệt lại. Không dùng lệnh dưới đây khi còn người dùng hay dịch vụ đang ghi.

~~~powershell
$plan = Read-Host 'SHA256 plan da duyet'
& $python @opts --apply $plan --maintenance --backup-verified --history-verified
if ($LASTEXITCODE -ne 0) { throw 'Inspect audit and both databases before retry' }
& $python @opts
~~~

Công cụ tạo DOOR3_INTENT, giữ khóa ghi SQLite, tái đối chiếu, gọi ingest_raw_event_record và extract_event_values, chỉ chuyển ID sự kiện vừa tạo cho _push_batch_sync của ứng dụng. Không chạy sync_pending_events. Kiểm tra lại SQL theo ID, giây, tên bộ và sê-ri trước khi xác nhận sql_synced, ghi DOOR3_VERIFIED và commit SQLite. Kiểm tra số verified, danh sách ID nội bộ ở audit, sự kiện đúng cửa 3, số candidate còn 0 và review không tăng. Kiểm tra cửa khác không đổi. Nếu SQL đã có từ trước mà web thiếu thì giữ để đối soát riêng.

## Sự cố và hoàn tác

Không có giao dịch phân tán. Khi lỗi, SQLite chưa commit sẽ rollback, DOOR3_INTENT vẫn còn nếu đã qua bước này. SQL có thể đã commit một phần. Giữ worker dừng, kiểm tra audit, chạy preview, so chênh lệch existing_sql và existing_web với lần trước. Không tự chèn SQL hoặc xóa lượt. Chạy lại chỉ sau phê duyệt plan mới, khóa đã có SQL luôn được loại. Những khóa chỉ có SQL cần quản trị viên kiểm tra riêng để khôi phục lịch sử web. Với bản ghi đã commit, dùng điểm phục hồi trong môi trường tách biệt và xin duyệt sửa theo lô, không khôi phục đè toàn hệ thống.

Muốn lùi mã khi đang dừng, kiểm tra worktree không có thay đổi mã theo dõi, dùng git switch --detach $old và kiểm tra git rev-parse HEAD. Không lùi dữ liệu theo mã. Nếu chỉ dùng worktree bảo trì thì bản chạy chính chưa bị cập nhật.

## Khởi động dịch vụ là quyết định riêng

Poller lần đầu nhìn lại tới 24 giờ trên nhiều bộ, Fast-Poll có thể đọc lại 15 phút. Bản sửa parser dùng chung nên khởi động lại có thể ghi lịch sử cửa 2 và thiết bị khác. Không có lựa chọn sẵn chỉ chạy cửa 3. Nếu chưa duyệt tác động này, không khởi động bản mới, dùng cửa sổ bảo trì và phương án vận hành đã duyệt trước khi dừng. Sau khi được duyệt, với native dùng .\start-native.ps1 đúng thư mục đã xác minh. Kiểm tra Health, Events, SQL, hàng đợi và log sau ít nhất một chu kỳ đối soát 300 giây, đối chiếu một lượt xác thực mới với ID và thời gian. Online hay số chờ 0 không thay thế kiểm tra lượt thực.
