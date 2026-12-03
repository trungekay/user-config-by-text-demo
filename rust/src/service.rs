use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::models::{ConfigRegistry, UserRecord};

pub fn load_registry(path: impl AsRef<Path>) -> Result<ConfigRegistry, String> {
    let raw = fs::read_to_string(path.as_ref())
        .map_err(|e| format!("Không đọc được registry {:?}: {}", path.as_ref(), e))?;
    serde_json::from_str(&raw).map_err(|e| format!("Lỗi parse JSON registry: {}", e))
}

fn default_config(registry: &ConfigRegistry) -> BTreeMap<String, Value> {
    let mut cfg = BTreeMap::new();
    for item in &registry.configs {
        cfg.insert(item.key.clone(), item.default.clone());
    }
    cfg
}

use std::collections::BTreeMap;

pub fn create_mock_users(registry: &ConfigRegistry) -> HashMap<String, UserRecord> {
    let mut users = HashMap::new();

    let mut admin_cfg = default_config(registry);
    admin_cfg.insert("role.system_role".into(), json!("ERP_ADMIN"));
    admin_cfg.insert("scope.branches".into(), json!(["HN", "HCM", "DN", "CT"]));
    admin_cfg.insert("purchasing.order.approve".into(), json!(true));
    admin_cfg.insert("purchasing.approval_limit".into(), json!(5_000_000_000i64));
    users.insert(
        "admin_01".into(),
        UserRecord {
            user_id: "admin_01".into(),
            full_name: "Lê Minh Quản".into(),
            aliases: vec!["Quản".into(), "anh Quản".into()],
            title: "Quản trị hệ thống ERP".into(),
            department: "IT".into(),
            system_role: "ERP_ADMIN".into(),
            config: admin_cfg,
        },
    );

    let mut mgr_cfg = default_config(registry);
    mgr_cfg.insert("role.system_role".into(), json!("PURCHASING_MANAGER"));
    mgr_cfg.insert("scope.branches".into(), json!(["HN", "HCM"]));
    mgr_cfg.insert("purchasing.order.approve".into(), json!(true));
    mgr_cfg.insert("purchasing.approval_limit".into(), json!(200_000_000i64));
    users.insert(
        "mgr_01".into(),
        UserRecord {
            user_id: "mgr_01".into(),
            full_name: "Phạm Thị Lan".into(),
            aliases: vec!["chị Lan".into(), "Lan".into()],
            title: "Trưởng phòng Mua hàng".into(),
            department: "PURCHASING".into(),
            system_role: "DEPARTMENT_MANAGER".into(),
            config: mgr_cfg,
        },
    );

    let staff_cfg = default_config(registry);
    users.insert(
        "staff_01".into(),
        UserRecord {
            user_id: "staff_01".into(),
            full_name: "Đỗ Văn Bình".into(),
            aliases: vec!["Bình".into()],
            title: "Nhân viên Kho".into(),
            department: "INVENTORY".into(),
            system_role: "STAFF".into(),
            config: staff_cfg,
        },
    );

    let mut nam_cfg = default_config(registry);
    nam_cfg.insert("role.system_role".into(), json!("ACCOUNTANT"));
    nam_cfg.insert("scope.branches".into(), json!(["HCM"]));
    nam_cfg.insert("purchasing.approval_limit".into(), json!(10_000_000i64));
    users.insert(
        "user_nam".into(),
        UserRecord {
            user_id: "user_nam".into(),
            full_name: "Nguyễn Hoàng Nam".into(),
            aliases: vec!["anh Nam".into(), "Nam".into(), "Nam kế toán".into()],
            title: "Kế toán viên".into(),
            department: "ACCOUNTING".into(),
            system_role: "ACCOUNTANT".into(),
            config: nam_cfg,
        },
    );

    let mut a1_cfg = default_config(registry);
    a1_cfg.insert("scope.branches".into(), json!(["HN"]));
    users.insert(
        "user_a_01".into(),
        UserRecord {
            user_id: "user_a_01".into(),
            full_name: "Nguyễn Văn A".into(),
            aliases: vec!["anh A".into(), "A".into()],
            title: "Chuyên viên Mua hàng".into(),
            department: "PURCHASING".into(),
            system_role: "STAFF".into(),
            config: a1_cfg,
        },
    );

    let mut a2_cfg = default_config(registry);
    a2_cfg.insert("role.system_role".into(), json!("WAREHOUSE_LEAD"));
    a2_cfg.insert("scope.branches".into(), json!(["HCM"]));
    users.insert(
        "user_a_02".into(),
        UserRecord {
            user_id: "user_a_02".into(),
            full_name: "Trần Văn A".into(),
            aliases: vec!["anh A".into(), "A".into()],
            title: "Thủ kho".into(),
            department: "INVENTORY".into(),
            system_role: "WAREHOUSE_LEAD".into(),
            config: a2_cfg,
        },
    );

    users
}
