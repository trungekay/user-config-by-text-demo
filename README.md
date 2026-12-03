# JEV ERP User Configurator (Rust + `jev` SDK + SQLite)

Hệ thống cấu hình người dùng AI ERP bằng ngôn ngữ tự nhiên tiếng Việt, xây dựng trên **Rust**, crate **`jev = "0.1.2"`**, **SQLite (`rusqlite`)**, **Gateway (`mock=true/false`)**, và **Web UI (`http://127.0.0.1:8080`)**.

## Kiến trúc & Luồng xử lý

1. **Classification & NLU ([parser.rs](rust/src/parser.rs))**:
   - Đọc động từ `registry/erp_config_schema.json` (3 nhóm: `PERMISSION`, `DATA_SCOPE`, `SETTING`).
   - Hỗ trợ hội thoại nhiều lượt (`Session`), Smart Auto-Fill Draft + Quick Option Chips khi thiếu thông tin, và thêm/sửa/xóa user bằng ngôn ngữ tự nhiên.
2. **Gateway (`mock=true/false`) ([gateway.rs](rust/src/gateway.rs))**:
   - Chạy `mock=true` trước để kiểm tra RBAC (chống leo thang đặc quyền), ràng buộc `options`/`min-max`, và sinh Diff `old_value -> new_value` mà không sửa DB thật.
3. **Risk Score & Gate**:
   - Đưa kết quả mock vào `jev` (`Question::noul`) + quy tắc rủi ro để tính `risk_score` (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`).
   - Risk thấp $\rightarrow$ tự động gọi Gateway (`mock=false`) lưu vào SQLite.
   - Risk cao $\rightarrow$ dừng lại hiển thị bảng Diff + Risk Score và hỏi xác nhận người dùng.
4. **SQLite & 1-Click Rollback ([db.rs](rust/src/db.rs))**:
   - Lưu bảng `users` và `audit_logs` (kèm `rollback_snapshot_json`) vào `jev_erp.db`.

## Cài đặt & Chạy thử

```powershell
# 1. Tạo file .env từ mẫu
copy .env.example .env
# Điền JEV_API_KEY vào .env

# 2. Chạy unit tests + 30 test cases từ rust/tests/test_cases.json
cd rust
cargo test

# 3. Chạy batch 30 test cases với live JEV
cargo run -- --batch

# 4. Chạy Web UI (http://127.0.0.1:8080)
cargo run
```
