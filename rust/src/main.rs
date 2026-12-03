mod db;
mod gateway;
mod models;
mod parser;
mod service;
mod validator;

use std::collections::HashMap;
use std::path::PathBuf;

use db::SqliteStore;
use gateway::{ErpGateway, GatewayRequest, GatewayResult, RiskAssessment};
use models::{ClarificationKind, ParseStatus};
use parser::{JevConfigParser, Session};
use serde::Deserialize;
use serde_json::{json, Value};
use service::{create_mock_users, load_registry};
use tiny_http::{Header, Method, Response, Server};
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../web/index.html");

fn registry_path() -> PathBuf {
    let local = PathBuf::from("../registry/erp_config_schema.json");
    if local.exists() {
        return local;
    }
    PathBuf::from("registry/erp_config_schema.json")
}

fn db_path() -> PathBuf {
    let local = PathBuf::from("../jev_erp.db");
    if PathBuf::from("../registry/erp_config_schema.json").exists() {
        return local;
    }
    PathBuf::from("jev_erp.db")
}

enum PendingOp {
    Config(GatewayRequest),
    CreateUser {
        actor_id: String,
        user_id: String,
        full_name: String,
        aliases: Vec<String>,
        title: String,
        department: String,
        system_role: String,
    },
    UpdateUser {
        actor_id: String,
        user_id: String,
        full_name: String,
        aliases: Vec<String>,
        title: String,
        department: String,
        system_role: String,
    },
    DeleteUser {
        actor_id: String,
        user_id: String,
    },
}

struct PendingAction {
    op: PendingOp,
    risk_score: f64,
    risk_level: String,
}

fn strip_filler_tail(s: &str) -> String {
    let re = regex::Regex::new(
        r"(?i)(?:\s+(?:đi|di|nhé|nhe|nha|nhá|giúp|giup|hộ|ho|giùm|gium|luôn|luon|với|voi|mình|minh|tôi|toi|nào|nao|ngay|vào\s+hệ\s+thống|vao\s+he\s+thong|vào\s+công\s+ty|vao\s+cong\s+ty|ra\s+khỏi\s+hệ\s+thống|ra\s+khoi\s+he\s+thong|khỏi\s+hệ\s+thống|khoi\s+he\s+thong))+$",
    )
    .unwrap();
    re.replace(s.trim(), "").trim().to_string()
}

fn has_config_keyword(norm_cmd: &str) -> bool {
    let cfg_kws = [
        "chi nhanh",
        "kho ",
        " kho",
        "quyen",
        "vai tro",
        "role",
        "email",
        "zalo",
        "mfa",
        "2fa",
        "theme",
        "giao dien",
        "han muc",
        "gioi han",
        "canh bao",
        "timeout",
        "ngon ngu",
        "ngu canh",
        "context",
        "bang luong",
        "ton kho",
        "tan suat",
        "nhac nho",
        "tin cay",
    ];
    cfg_kws.iter().any(|kw| norm_cmd.contains(kw))
}

fn try_user_crud_text(
    gw: &ErpGateway,
    actor_id: &str,
    raw_command: &str,
    forced_target: Option<&str>,
    pending: &mut HashMap<String, PendingAction>,
) -> Option<Value> {
    let norm_cmd = parser::norm(raw_command);
    let actor_role = gw
        .users
        .get(actor_id)
        .map(|u| u.system_role.as_str())
        .unwrap_or("STAFF");

    // 1. Delete user via natural text: "xóa user_nam", "xóa anh Nam đi", "cho user_nam nghỉ việc", "delete Bình"
    let re_del = regex::Regex::new(
        r"^(?:hay\s+|vui\s+long\s+|giup\s+|minh\s+muon\s+|toi\s+muon\s+)?(?:xoa\s+bo|xoa|loai\s+bo|sa\s+thai|delete|del|remove)\s+(?:(?:nguoi\s+dung|user|nhan\s+vien|tai\s+khoan)\b\s*)?(.+)$",
    )
    .unwrap();
    let re_fire = regex::Regex::new(
        r"^(?:cho|duoi)\s+(?:(?:nguoi\s+dung|user|nhan\s+vien|tai\s+khoan)\b\s*)?(.+?)\s+(?:nghi\s+viec|nghi|thoi\s+viec)(?:\s+.*)?$",
    )
    .unwrap();

    let del_hint_opt = if !has_config_keyword(&norm_cmd) {
        re_del
            .captures(&norm_cmd)
            .map(|c| strip_filler_tail(&c[1]))
            .or_else(|| re_fire.captures(&norm_cmd).map(|c| strip_filler_tail(&c[1])))
    } else {
        None
    };

    if let Some(hint) = del_hint_opt {
        let hint = hint.trim();
        let target_opt = forced_target.map(|s| s.to_string()).or_else(|| {
            let mut matches: Vec<String> = Vec::new();
            for u in gw.users.values() {
                if parser::norm(&u.user_id) == hint
                    || parser::norm(&u.full_name) == hint
                    || parser::norm(&u.full_name).contains(hint)
                    || u.aliases.iter().any(|a| parser::norm(a) == hint)
                {
                    matches.push(u.user_id.clone());
                }
            }
            if matches.len() == 1 {
                Some(matches.remove(0))
            } else {
                None
            }
        });

        let Some(target_id) = target_opt else {
            let candidates: Vec<Value> = gw
                .users
                .values()
                .filter(|u| {
                    parser::norm(&u.full_name).contains(hint)
                        || u.aliases.iter().any(|a| parser::norm(a) == hint)
                })
                .map(|u| {
                    json!({
                        "user_id": u.user_id,
                        "full_name": u.full_name,
                        "title": u.title,
                        "department": u.department,
                    })
                })
                .collect();
            return Some(json!({
                "status": "NEEDS_CLARIFICATION",
                "operation_group": "USER_CRUD (DELETE)",
                "message": format!("Chưa xác định duy nhất user cần xóa cho '{}'. Vui lòng chọn hoặc nhập user_id:", hint),
                "candidates": candidates,
                "original_command": raw_command,
            }));
        };

        if actor_role != "ERP_ADMIN" {
            return Some(json!({
                "status": "BLOCKED",
                "operation_group": "USER_CRUD (DELETE)",
                "risk_score": 0.95,
                "risk_level": "CRITICAL",
                "risk_reasons": ["Chỉ ERP_ADMIN mới được xóa người dùng."],
                "errors": ["Không đủ thẩm quyền: chỉ ERP_ADMIN mới được xóa người dùng."],
            }));
        }
        if target_id == actor_id {
            return Some(json!({
                "status": "BLOCKED",
                "operation_group": "USER_CRUD (DELETE)",
                "risk_score": 0.95,
                "risk_level": "CRITICAL",
                "risk_reasons": ["Không thể tự xóa chính mình."],
                "errors": ["Không thể tự xóa chính tài khoản đang thao tác."],
            }));
        }
        let target = &gw.users[&target_id];
        let pending_id = format!("pend_{}", &Uuid::new_v4().simple().to_string()[..8]);
        pending.insert(
            pending_id.clone(),
            PendingAction {
                op: PendingOp::DeleteUser {
                    actor_id: actor_id.to_string(),
                    user_id: target_id.clone(),
                },
                risk_score: 0.95,
                risk_level: "CRITICAL".to_string(),
            },
        );
        return Some(json!({
            "status": "AWAITING_CONFIRMATION",
            "pending_id": pending_id,
            "operation_group": "USER_CRUD (DELETE)",
            "jev_telemetry": "text CRUD -> delete_user (mock=true)",
            "mock_tx_id": format!("mock_del_{}", &target_id),
            "diffs": [{
                "key": format!("users.{}", target_id),
                "group": "USER_CRUD",
                "op": "SET",
                "old_value": format!("{} ({})", target.full_name, target.system_role),
                "new_value": "DELETED",
                "sensitive": true,
                "description": "Xóa người dùng khỏi SQLite",
            }],
            "risk_score": 0.95,
            "risk_level": "CRITICAL",
            "risk_reasons": [format!("Xóa vĩnh viễn người dùng {} ({}) khỏi SQLite", target.full_name, target_id)],
        }));
    }

    // 2. Create user via natural text: "thêm/tạo/tuyển [người dùng/nhân viên] <Tên> [phòng ...]"
    let re_add = regex::Regex::new(
        r"^(?:hay\s+|vui\s+long\s+|minh\s+muon\s+|toi\s+muon\s+)?(?:them|tao|tuyen|mo\s+tai\s+khoan|add)\s+(?:(?:nguoi\s+dung|user|nhan\s+vien|tai\s+khoan)(?:\s+moi)?\b\s*)?(.+)$",
    )
    .unwrap();
    if !has_config_keyword(&norm_cmd) && re_add.is_match(&norm_cmd) {
        if actor_role != "ERP_ADMIN" {
            return Some(json!({
                "status": "BLOCKED",
                "operation_group": "USER_CRUD (CREATE)",
                "risk_score": 0.85,
                "risk_level": "HIGH",
                "risk_reasons": ["Chỉ ERP_ADMIN mới được tạo người dùng mới."],
                "errors": ["Không đủ thẩm quyền: chỉ ERP_ADMIN mới được tạo người dùng."],
            }));
        }
        let re_orig = regex::Regex::new(
            r"(?i)^(?:hãy\s+|vui\s+lòng\s+|mình\s+muốn\s+|tôi\s+muốn\s+)?(?:thêm|tạo|tuyển|mở\s+tài\s+khoản|add)\s+(?:(?:người\s+dùng|user|nhân\s+viên|tài\s+khoản)(?:\s+mới)?\b\s*)?(.+)$",
        )
        .unwrap();
        let tail = re_orig
            .captures(raw_command.trim())
            .map(|c| strip_filler_tail(&c[1]))
            .unwrap_or_default();
        let name_part = tail
            .split([',', ';'])
            .next()
            .unwrap_or(&tail)
            .split(" phòng ")
            .next()
            .unwrap_or(&tail)
            .split(" vào phòng ")
            .next()
            .unwrap_or(&tail)
            .split(" role ")
            .next()
            .unwrap_or(&tail)
            .split(" vai trò ")
            .next()
            .unwrap_or(&tail)
            .split(" làm ")
            .next()
            .unwrap_or(&tail)
            .trim()
            .to_string();

        if name_part.is_empty() {
            return None;
        }
        let slug = parser::norm(&name_part)
            .split_whitespace()
            .last()
            .unwrap_or("new")
            .to_string();
        let mut candidate_id = format!("user_{slug}");
        let mut idx = 2;
        while gw.users.contains_key(&candidate_id) {
            candidate_id = format!("user_{slug}_{idx}");
            idx += 1;
        }
        let last_word = name_part.split_whitespace().last().unwrap_or(&name_part).to_string();
        let aliases = vec![last_word.clone(), format!("anh {last_word}")];

        let (dept, title, role) = if norm_cmd.contains("ke toan") {
            ("ACCOUNTING", "Kế toán viên", "ACCOUNTANT")
        } else if norm_cmd.contains("mua hang") {
            ("PURCHASING", "Chuyên viên Mua hàng", "PURCHASING_MANAGER")
        } else if norm_cmd.contains("kho") {
            ("INVENTORY", "Thủ kho", "WAREHOUSE_LEAD")
        } else if norm_cmd.contains("admin") {
            ("IT", "Quản trị hệ thống", "ERP_ADMIN")
        } else {
            ("SALES", "Nhân viên", "STAFF")
        };

        let pending_id = format!("pend_{}", &Uuid::new_v4().simple().to_string()[..8]);
        pending.insert(
            pending_id.clone(),
            PendingAction {
                op: PendingOp::CreateUser {
                    actor_id: actor_id.to_string(),
                    user_id: candidate_id.clone(),
                    full_name: name_part.clone(),
                    aliases,
                    title: title.to_string(),
                    department: dept.to_string(),
                    system_role: role.to_string(),
                },
                risk_score: 0.75,
                risk_level: "HIGH".to_string(),
            },
        );
        return Some(json!({
            "status": "AWAITING_CONFIRMATION",
            "pending_id": pending_id,
            "operation_group": "USER_CRUD (CREATE)",
            "jev_telemetry": "text CRUD -> create_user (mock=true)",
            "mock_tx_id": format!("mock_add_{}", &candidate_id),
            "diffs": [{
                "key": format!("users.{}", candidate_id),
                "group": "USER_CRUD",
                "op": "SET",
                "old_value": Value::Null,
                "new_value": format!("{} ({}, {}, {})", name_part, role, dept, title),
                "sensitive": true,
                "description": "Tạo người dùng mới trong SQLite",
            }],
            "risk_score": 0.75,
            "risk_level": "HIGH",
            "risk_reasons": [format!("Tạo tài khoản mới '{}' với vai trò {}", candidate_id, role)],
        }));
    }

    // 3. Update user name via text: "sửa/đổi tên <user> thành <Tên mới>"
    let re_upd = regex::Regex::new(
        r"(?i)^(?:hãy\s+|vui\s+lòng\s+)?(?:sửa|đổi)\s+(?:tên|họ\s+tên)\s+(?:(?:người\s+dùng|user|nhân\s+viên)\b\s*)?(.+?)\s+(?:thành|sang|là)\s+(.+)$",
    )
    .unwrap();
    if let Some(caps) = re_upd.captures(raw_command.trim()) {
        let hint = parser::norm(caps[1].trim());
        let new_name = caps[2].trim().to_string();
        let target_opt = forced_target.map(|s| s.to_string()).or_else(|| {
            let matches: Vec<String> = gw
                .users
                .values()
                .filter(|u| {
                    parser::norm(&u.user_id) == hint
                        || parser::norm(&u.full_name).contains(&hint)
                        || u.aliases.iter().any(|a| parser::norm(a) == hint)
                })
                .map(|u| u.user_id.clone())
                .collect();
            if matches.len() == 1 {
                Some(matches[0].clone())
            } else {
                None
            }
        });
        if let Some(target_id) = target_opt {
            if actor_role != "ERP_ADMIN" {
                return Some(json!({
                    "status": "BLOCKED",
                    "operation_group": "USER_CRUD (UPDATE)",
                    "risk_score": 0.65,
                    "risk_level": "HIGH",
                    "risk_reasons": ["Chỉ ERP_ADMIN mới được sửa hồ sơ người dùng."],
                    "errors": ["Không đủ thẩm quyền sửa hồ sơ người dùng."],
                }));
            }
            let target = gw.users[&target_id].clone();
            let pending_id = format!("pend_{}", &Uuid::new_v4().simple().to_string()[..8]);
            pending.insert(
                pending_id.clone(),
                PendingAction {
                    op: PendingOp::UpdateUser {
                        actor_id: actor_id.to_string(),
                        user_id: target_id.clone(),
                        full_name: new_name.clone(),
                        aliases: target.aliases.clone(),
                        title: target.title.clone(),
                        department: target.department.clone(),
                        system_role: target.system_role.clone(),
                    },
                    risk_score: 0.55,
                    risk_level: "HIGH".to_string(),
                },
            );
            return Some(json!({
                "status": "AWAITING_CONFIRMATION",
                "pending_id": pending_id,
                "operation_group": "USER_CRUD (UPDATE)",
                "jev_telemetry": "text CRUD -> update_user (mock=true)",
                "mock_tx_id": format!("mock_upd_{}", &target_id),
                "diffs": [{
                    "key": format!("users.{}.full_name", target_id),
                    "group": "USER_CRUD",
                    "op": "SET",
                    "old_value": target.full_name,
                    "new_value": new_name,
                    "sensitive": false,
                    "description": "Cập nhật họ tên người dùng trong SQLite",
                }],
                "risk_score": 0.55,
                "risk_level": "HIGH",
                "risk_reasons": [format!("Cập nhật họ tên cho user '{}'", target_id)],
            }));
        }
    }

    None
}

#[derive(Deserialize)]
struct CommandPayload {
    actor_id: String,
    command: String,
    /// A target picked explicitly from the clarification buttons.
    target_user_id: Option<String>,
}

#[derive(Deserialize)]
struct ConfirmPayload {
    pending_id: String,
}

#[derive(Deserialize)]
struct RollbackPayload {
    audit_id: String,
}

#[derive(Deserialize)]
struct UserUpsertPayload {
    actor_id: String,
    user_id: String,
    full_name: String,
    aliases: Vec<String>,
    title: String,
    department: String,
    system_role: String,
}

#[derive(Deserialize)]
struct UserDeletePayload {
    actor_id: String,
    user_id: String,
}

fn json_response(body: Value, status_code: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::from_data(bytes)
        .with_status_code(status_code)
        .with_header(Header::from_bytes("Content-Type", "application/json; charset=utf-8").unwrap())
}

/// Merges `extra` on top of the shared payload fields.
fn build_auto_fill(
    gw: &ErpGateway,
    session: &Session,
    parse_res: &models::JevParseResult,
    raw_cmd: &str,
) -> Value {
    let target_id = parse_res
        .target_user_id
        .as_deref()
        .or(session.last_target.as_deref());
    let target_label = target_id
        .and_then(|id| gw.users.get(id))
        .map(|u| u.full_name.clone())
        .unwrap_or_else(|| "anh Nam".to_string());

    if parse_res.status == ParseStatus::NeedsClarification {
        match parse_res.clarification_kind {
            Some(ClarificationKind::Target) => {
                let mut opts: Vec<Value> = Vec::new();
                if !parse_res.candidate_user_ids.is_empty() {
                    for id in &parse_res.candidate_user_ids {
                        if let Some(u) = gw.users.get(id) {
                            opts.push(json!({
                                "label": format!("{} ({})", u.full_name, u.user_id),
                                "fill_text": format!("{} ({})", raw_cmd, u.user_id),
                                "mode": "command",
                                "auto_run": true,
                            }));
                        }
                    }
                } else {
                    let mut ids: Vec<&String> = gw.users.keys().collect();
                    ids.sort();
                    for id in ids {
                        let u = &gw.users[id];
                        opts.push(json!({
                            "label": format!("{} ({})", u.full_name, u.user_id),
                            "fill_text": format!("{} ({})", raw_cmd, u.user_id),
                            "mode": "command",
                            "auto_run": true,
                        }));
                    }
                }
                let draft = opts
                    .first()
                    .and_then(|o| o["fill_text"].as_str())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("{} (user_nam)", raw_cmd));
                return json!({
                    "draft_text": draft,
                    "quick_options": opts,
                });
            }
            Some(ClarificationKind::Value) => {
                let missing_key = session
                    .awaiting_value
                    .as_ref()
                    .map(|a| a.0.clone())
                    .or_else(|| {
                        parse_res
                            .summary_vi
                            .strip_prefix("Thiếu giá trị cho ")
                            .map(|s| s.trim_end_matches('.').to_string())
                    })
                    .unwrap_or_default();
                let schema = gw.registry.configs.iter().find(|c| c.key == missing_key);
                let mut opts: Vec<Value> = Vec::new();
                let mut suggested_val = "50 triệu".to_string();

                if let Some(sc) = schema {
                    if let Some(options) = &sc.options {
                        let cur_val = target_id
                            .and_then(|id| gw.users.get(id))
                            .and_then(|u| u.config.get(&sc.key))
                            .and_then(|v| v.as_str());
                        for o in options {
                            let is_cur = cur_val == Some(o.as_str());
                            let lbl = if is_cur { format!("{o} (hiện tại)") } else { o.clone() };
                            opts.push(json!({
                                "label": lbl,
                                "fill_text": o,
                                "draft_preview": format!("{} {}", raw_cmd, o),
                                "mode": "value",
                                "auto_run": true,
                            }));
                        }
                        suggested_val = options
                            .iter()
                            .find(|o| Some(o.as_str()) != cur_val)
                            .or_else(|| options.first())
                            .cloned()
                            .unwrap_or_else(|| "default".into());
                    } else if sc.value_type == "number" {
                        let presets: &[&str] = match sc.key.as_str() {
                            "purchasing.approval_limit" => &["10 triệu", "50 triệu", "200 triệu", "1 tỷ"],
                            "security.session_timeout_minutes" => &["15 phút", "30 phút", "60 phút", "120 phút"],
                            "notification.approval_reminder_hours" => &["6 giờ", "12 giờ", "24 giờ", "48 giờ"],
                            "ai_copilot.confidence_threshold" => &["0.7", "0.85", "0.95"],
                            _ => &["10", "50", "100"],
                        };
                        suggested_val = presets.get(1).unwrap_or(&presets[0]).to_string();
                        for p in presets {
                            opts.push(json!({
                                "label": p,
                                "fill_text": p,
                                "draft_preview": format!("{} {}", raw_cmd, p),
                                "mode": "value",
                                "auto_run": true,
                            }));
                        }
                    } else {
                        suggested_val = "bật".to_string();
                        for b in ["bật", "tắt"] {
                            opts.push(json!({
                                "label": b,
                                "fill_text": b,
                                "draft_preview": format!("{} {}", raw_cmd, b),
                                "mode": "value",
                                "auto_run": true,
                            }));
                        }
                    }
                }
                return json!({
                    "draft_text": format!("{} {}", raw_cmd, suggested_val),
                    "quick_options": opts,
                });
            }
            _ => {}
        }
    }

    // Action missing or UNSUPPORTED: suggest diverse complete commands
    let who = target_id.unwrap_or("anh Nam");
    let suggestions = [
        ("🌙 Bật dark mode", format!("bật dark mode cho {who}")),
        ("🌐 Ngôn ngữ tiếng Anh", format!("đổi ngôn ngữ tiếng Anh cho {who}")),
        ("💬 Bật Zalo & Email", format!("bật thông báo Zalo và Email cho {who}")),
        ("🏢 Thêm chi nhánh HN", format!("thêm chi nhánh HN cho {who}")),
        ("💰 Duyệt PO + 50 triệu", format!("cho {who} quyền duyệt đơn mua, hạn mức 50 triệu")),
        ("🔒 Bật MFA + timeout 60p", format!("bật MFA và timeout 60 phút cho {who}")),
    ];
    let opts: Vec<Value> = suggestions
        .iter()
        .map(|(lbl, cmd)| {
            json!({
                "label": lbl,
                "fill_text": cmd,
                "mode": "command",
                "auto_run": true,
            })
        })
        .collect();
    json!({
        "draft_text": format!("Cấu hình cho {target_label}: bật dark mode và thông báo Zalo"),
        "quick_options": opts,
    })
}

fn with_base(base: &Value, extra: Value) -> Value {
    let mut obj = base.as_object().cloned().unwrap_or_default();
    if let Some(extra_obj) = extra.as_object() {
        for (k, v) in extra_obj {
            obj.insert(k.clone(), v.clone());
        }
    }
    Value::Object(obj)
}

fn html_response(html: &str) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_string(html)
        .with_status_code(200)
        .with_header(Header::from_bytes("Content-Type", "text/html; charset=utf-8").unwrap())
}

fn run_web_server() {
    let registry = load_registry(registry_path()).expect("Failed to load registry");
    let seed = create_mock_users(&registry);
    let store = SqliteStore::open(db_path()).expect("Failed to open SQLite DB");
    let mut parser = JevConfigParser::from_env(registry.clone());
    let mut gw = ErpGateway::with_sqlite(store, seed, registry).expect("Failed to init gateway");
    let mut sessions: HashMap<String, Session> = HashMap::new();
    let mut pending: HashMap<String, PendingAction> = HashMap::new();

    let addr = "127.0.0.1:8080";
    let server = Server::http(addr).expect("Failed to bind HTTP server");
    println!("========================================================================");
    println!("  JEV ERP User Configurator (SQLite + Rust Gateway + HTML UI)");
    println!("  SQLite DB : {:?}", db_path());
    println!("  Web UI    : http://{addr}");
    println!("  CLI Demo  : cargo run -- --demo");
    println!("========================================================================");

    for request in server.incoming_requests() {
        let mut request = request;
        let url = request.url().to_string();
        let method = request.method().clone();

        if method == Method::Get && (url == "/" || url == "/index.html") {
            let _ = request.respond(html_response(INDEX_HTML));
            continue;
        }

        if method == Method::Get && url == "/api/state" {
            let mut users_list: Vec<Value> = gw
                .users
                .values()
                .map(|u| {
                    json!({
                        "user_id": u.user_id,
                        "full_name": u.full_name,
                        "aliases": u.aliases,
                        "title": u.title,
                        "department": u.department,
                        "system_role": u.system_role,
                        "config": u.config,
                    })
                })
                .collect();
            users_list.sort_by(|a, b| a["user_id"].as_str().cmp(&b["user_id"].as_str()));

            let audits_list: Vec<Value> = gw
                .audit_logs
                .iter()
                .map(|a| {
                    let (score, level) = gw
                        .audit_risk_meta
                        .get(&a.audit_id)
                        .cloned()
                        .unwrap_or((0.0, "LOW".into()));
                    json!({
                        "audit_id": a.audit_id,
                        "timestamp": a.timestamp,
                        "actor_id": a.actor_id,
                        "target_user_id": a.target_user_id,
                        "raw_command": a.raw_command,
                        "changes": a.changes,
                        "risk_score": score,
                        "risk_level": level,
                        "rolled_back": a.rolled_back,
                    })
                })
                .collect();

            let _ = request.respond(json_response(
                json!({ "users": users_list, "audit_logs": audits_list }),
                200,
            ));
            continue;
        }

        let mut body_str = String::new();
        let _ = request.as_reader().read_to_string(&mut body_str);

        if method == Method::Post && url == "/api/command" {
            let Ok(payload) = serde_json::from_str::<CommandPayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            if !gw.users.contains_key(&payload.actor_id) {
                let _ = request.respond(json_response(
                    json!({"error": format!("Actor '{}' không tồn tại.", payload.actor_id)}),
                    400,
                ));
                continue;
            }

            if let Some(crud_resp) = try_user_crud_text(
                &gw,
                &payload.actor_id,
                &payload.command,
                payload.target_user_id.as_deref(),
                &mut pending,
            ) {
                let _ = request.respond(json_response(crud_resp, 200));
                continue;
            }

            let user_refs: Vec<_> = gw.users.values().collect();
            let session = sessions.entry(payload.actor_id.clone()).or_default();
            let (group, parse_res, telemetry) = parser.parse_command(
                &payload.command,
                &payload.actor_id,
                &user_refs,
                session,
                payload.target_user_id.as_deref(),
            );
            session.note = match parse_res.status {
                ParseStatus::Ready => None,
                _ => Some(
                    parse_res
                        .clarification_question
                        .clone()
                        .unwrap_or_else(|| parse_res.summary_vi.clone()),
                ),
            };

            // Helper payloads shared by every reply shape.
            let base = json!({
                "operation_group": group.to_string(),
                "jev_telemetry": telemetry,
                "original_command": payload.command,
                "target_user_id": parse_res.target_user_id,
                "target_from_context": parse_res.target_from_context,
                "summary": parse_res.summary_vi,
                "notes": parse_res.notes,
                "context_target": session.last_target,
                "context_note": session.note,
            });

            let af = build_auto_fill(&gw, session, &parse_res, &payload.command);

            match parse_res.status {
                ParseStatus::NeedsClarification => {
                    let candidates: Vec<Value> = parse_res
                        .candidate_user_ids
                        .iter()
                        .filter_map(|id| gw.users.get(id))
                        .map(|u| {
                            json!({
                                "user_id": u.user_id,
                                "full_name": u.full_name,
                                "title": u.title,
                                "department": u.department,
                            })
                        })
                        .collect();
                    let kind = match parse_res.clarification_kind {
                        Some(ClarificationKind::Target) => "target",
                        Some(ClarificationKind::Action) => "action",
                        Some(ClarificationKind::Value) => "value",
                        None => "unknown",
                    };
                    let _ = request.respond(json_response(
                        with_base(&base, json!({
                            "status": "NEEDS_CLARIFICATION",
                            "kind": kind,
                            "message": parse_res.clarification_question
                                .unwrap_or_else(|| parse_res.summary_vi.clone()),
                            "candidates": candidates,
                            "target_user_id": parse_res.target_user_id,
                            "auto_fill": af,
                        })),
                        200,
                    ));
                }
                ParseStatus::Unsupported => {
                    let _ = request.respond(json_response(
                        with_base(&base, json!({
                            "status": "UNSUPPORTED",
                            "message": parse_res.summary_vi,
                            "auto_fill": af,
                        })),
                        200,
                    ));
                }
                ParseStatus::Ready => {
                    let req = GatewayRequest {
                        actor_id: payload.actor_id,
                        target_user_id: parse_res.target_user_id.clone().unwrap_or_default(),
                        raw_command: payload.command.clone(),
                        summary_vi: parse_res.summary_vi.clone(),
                        actions: parse_res.actions.clone(),
                    };
                    let mock_res = gw.execute(&req, true);
                    let mut risk = parser.assess_risk_from_mock(&payload.command, &mock_res);
                    if req.actions.iter().any(|a| a.origin == "jev") && mock_res.valid {
                        risk.requires_user_confirmation = true;
                        risk.reasons.push("Giá trị do JEV suy đoán, cần bạn xác nhận".into());
                    }

                    if !mock_res.valid {
                        let _ = request.respond(json_response(
                            with_base(&base, json!({
                                "status": "BLOCKED",
                                "mock_tx_id": mock_res.tx_id,
                                "errors": mock_res.errors,
                                "diffs": mock_res.diffs,
                                "risk_score": risk.risk_score,
                                "risk_level": risk.risk_level.to_string(),
                                "risk_reasons": risk.reasons,
                            })),
                            200,
                        ));
                        continue;
                    }

                    if mock_res.diffs.is_empty() {
                        let _ = request.respond(json_response(
                            with_base(&base, json!({
                                "status": "NO_CHANGE",
                                "message": "Yêu cầu không làm thay đổi cấu hình nào (giá trị hiện tại đã như vậy).",
                            })),
                            200,
                        ));
                        continue;
                    }

                    if risk.requires_user_confirmation {
                        let pending_id = format!("pend_{}", &Uuid::new_v4().simple().to_string()[..8]);
                        pending.insert(
                            pending_id.clone(),
                            PendingAction {
                                op: PendingOp::Config(req),
                                risk_score: risk.risk_score,
                                risk_level: risk.risk_level.to_string(),
                            },
                        );
                        let _ = request.respond(json_response(
                            with_base(&base, json!({
                                "status": "AWAITING_CONFIRMATION",
                                "pending_id": pending_id,
                                "mock_tx_id": mock_res.tx_id,
                                "diffs": mock_res.diffs,
                                "risk_score": risk.risk_score,
                                "risk_level": risk.risk_level.to_string(),
                                "risk_reasons": risk.reasons,
                            })),
                            200,
                        ));
                    } else {
                        let real_res =
                            gw.execute_with_risk(&req, false, risk.risk_score, &risk.risk_level.to_string());
                        let _ = request.respond(json_response(
                            with_base(&base, json!({
                                "status": "AUTO_COMMITTED",
                                "mock_tx_id": mock_res.tx_id,
                                "audit_id": real_res.audit_id,
                                "diffs": real_res.diffs,
                                "risk_score": risk.risk_score,
                                "risk_level": risk.risk_level.to_string(),
                                "risk_reasons": risk.reasons,
                            })),
                            200,
                        ));
                    }
                }
            }
            continue;
        }

        if method == Method::Post && url == "/api/context" {
            let Ok(payload) = serde_json::from_str::<CommandPayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            let removed = sessions.remove(&payload.actor_id).is_some();
            let _ = request.respond(json_response(
                json!({
                    "success": true,
                    "cleared": removed,
                    "message": if removed {
                        "Đã xoá ngữ cảnh hội thoại.".to_string()
                    } else {
                        "Chưa có ngữ cảnh nào để xoá.".to_string()
                    },
                }),
                200,
            ));
            continue;
        }

        if method == Method::Post && url == "/api/confirm" {
            let Ok(payload) = serde_json::from_str::<ConfirmPayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            let Some(act) = pending.remove(&payload.pending_id) else {
                let _ = request.respond(json_response(
                    json!({"error": "Không tìm thấy pending_id (hết hạn hoặc đã xác nhận)."}),
                    404,
                ));
                continue;
            };
            let resp_body = match act.op {
                PendingOp::Config(req) => {
                    let real_res =
                        gw.execute_with_risk(&req, false, act.risk_score, &act.risk_level);
                    json!({
                        "success": real_res.valid,
                        "audit_id": real_res.audit_id,
                        "diffs": real_res.diffs,
                        "errors": real_res.errors,
                    })
                }
                PendingOp::CreateUser {
                    actor_id,
                    user_id,
                    full_name,
                    aliases,
                    title,
                    department,
                    system_role,
                } => match gw.create_user(
                    &actor_id,
                    &user_id,
                    &full_name,
                    aliases,
                    &title,
                    &department,
                    &system_role,
                ) {
                    Ok(u) => json!({
                        "success": true,
                        "audit_id": format!("crud_create_{}", u.user_id),
                        "message": format!("Đã tạo user {} ({}) trong SQLite.", u.full_name, u.user_id),
                    }),
                    Err(e) => json!({ "success": false, "errors": [e] }),
                },
                PendingOp::UpdateUser {
                    actor_id,
                    user_id,
                    full_name,
                    aliases,
                    title,
                    department,
                    system_role,
                } => match gw.update_user(
                    &actor_id,
                    &user_id,
                    &full_name,
                    aliases,
                    &title,
                    &department,
                    &system_role,
                ) {
                    Ok(u) => json!({
                        "success": true,
                        "audit_id": format!("crud_update_{}", u.user_id),
                        "message": format!("Đã cập nhật user {} ({}) trong SQLite.", u.full_name, u.user_id),
                    }),
                    Err(e) => json!({ "success": false, "errors": [e] }),
                },
                PendingOp::DeleteUser { actor_id, user_id } => {
                    match gw.delete_user(&actor_id, &user_id) {
                        Ok(msg) => json!({
                            "success": true,
                            "audit_id": format!("crud_delete_{}", user_id),
                            "message": msg,
                        }),
                        Err(e) => json!({ "success": false, "errors": [e] }),
                    }
                }
            };
            let _ = request.respond(json_response(resp_body, 200));
            continue;
        }

        if method == Method::Post && url == "/api/rollback" {
            let Ok(payload) = serde_json::from_str::<RollbackPayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            match gw.rollback(&payload.audit_id) {
                Ok(rb) => {
                    let _ = request.respond(json_response(
                        json!({ "success": true, "message": rb.message }),
                        200,
                    ));
                }
                Err(err) => {
                    let _ = request.respond(json_response(
                        json!({ "success": false, "message": err }),
                        400,
                    ));
                }
            }
            continue;
        }

        if method == Method::Post && url == "/api/users" {
            let Ok(p) = serde_json::from_str::<UserUpsertPayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            match gw.create_user(
                &p.actor_id,
                &p.user_id,
                &p.full_name,
                p.aliases,
                &p.title,
                &p.department,
                &p.system_role,
            ) {
                Ok(u) => {
                    let _ = request.respond(json_response(
                        json!({ "success": true, "user_id": u.user_id, "message": format!("Đã tạo user {} ({}).", u.full_name, u.user_id) }),
                        200,
                    ));
                }
                Err(err) => {
                    let _ = request.respond(json_response(json!({ "success": false, "message": err }), 400));
                }
            }
            continue;
        }

        if method == Method::Post && url == "/api/users/update" {
            let Ok(p) = serde_json::from_str::<UserUpsertPayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            match gw.update_user(
                &p.actor_id,
                &p.user_id,
                &p.full_name,
                p.aliases,
                &p.title,
                &p.department,
                &p.system_role,
            ) {
                Ok(u) => {
                    let _ = request.respond(json_response(
                        json!({ "success": true, "user_id": u.user_id, "message": format!("Đã cập nhật user {} ({}).", u.full_name, u.user_id) }),
                        200,
                    ));
                }
                Err(err) => {
                    let _ = request.respond(json_response(json!({ "success": false, "message": err }), 400));
                }
            }
            continue;
        }

        if method == Method::Post && url == "/api/users/delete" {
            let Ok(p) = serde_json::from_str::<UserDeletePayload>(&body_str) else {
                let _ = request.respond(json_response(json!({"error": "Invalid JSON"}), 400));
                continue;
            };
            match gw.delete_user(&p.actor_id, &p.user_id) {
                Ok(msg) => {
                    let _ = request.respond(json_response(json!({ "success": true, "message": msg }), 200));
                }
                Err(err) => {
                    let _ = request.respond(json_response(json!({ "success": false, "message": err }), 400));
                }
            }
            continue;
        }

        let _ = request.respond(json_response(json!({"error": "Not found"}), 404));
    }
}

#[derive(Debug)]
enum DemoOutcome {
    Clarification,
    Unsupported,
    Blocked,
    AwaitingConfirmation(GatewayRequest, RiskAssessment),
    AutoCommitted(GatewayResult),
}

fn run_cli_step(
    gw: &mut ErpGateway,
    parser: &mut JevConfigParser,
    session: &mut Session,
    actor_id: &str,
    raw_command: &str,
) -> DemoOutcome {
    let user_refs: Vec<_> = gw.users.values().collect();
    let (group, parse_res, _) =
        parser.parse_command(raw_command, actor_id, &user_refs, session, None);
    println!("Input : {raw_command}");
    println!("  [1. Group] {group}");
    match parse_res.status {
        ParseStatus::NeedsClarification | ParseStatus::Unsupported => {
            println!("  [?] {}", parse_res.clarification_question.unwrap_or_else(|| parse_res.summary_vi.clone()));
            if parse_res.status == ParseStatus::Unsupported {
                DemoOutcome::Unsupported
            } else {
                DemoOutcome::Clarification
            }
        }
        ParseStatus::Ready => {
            let req = GatewayRequest {
                actor_id: actor_id.to_string(),
                target_user_id: parse_res.target_user_id.clone().unwrap_or_default(),
                raw_command: raw_command.to_string(),
                summary_vi: parse_res.summary_vi.clone(),
                actions: parse_res.actions.clone(),
            };
            let mock_res = gw.execute(&req, true);
            let mut risk = parser.assess_risk_from_mock(raw_command, &mock_res);
            if req.actions.iter().any(|a| a.origin == "jev") && mock_res.valid {
                risk.requires_user_confirmation = true;
            }
            println!(
                "  [2. Mock] valid={} | [3. Risk] {:.2} ({})",
                mock_res.valid, risk.risk_score, risk.risk_level
            );
            if !mock_res.valid {
                println!("    errors: {}", mock_res.errors.join("; "));
                return DemoOutcome::Blocked;
            }
            if risk.requires_user_confirmation {
                DemoOutcome::AwaitingConfirmation(req, risk)
            } else {
                let real_res =
                    gw.execute_with_risk(&req, false, risk.risk_score, &risk.risk_level.to_string());
                println!("  [4. Auto-commit] audit_id={:?}", real_res.audit_id);
                DemoOutcome::AutoCommitted(real_res)
            }
        }
    }
}

fn run_cli_demo() {
    let registry = load_registry(registry_path()).expect("Failed to load registry");
    let seed = create_mock_users(&registry);
    let store = SqliteStore::open_in_memory().expect("Failed to open SQLite memory DB");
    let mut parser = JevConfigParser::offline(registry.clone());
    let mut gw = ErpGateway::with_sqlite(store, seed, registry).expect("Failed to init gateway");
    let mut session = Session::default();

    assert!(matches!(
        run_cli_step(
            &mut gw,
            &mut parser,
            &mut session,
            "admin_01",
            "Cấu hình cho anh Nam: chuyển giao diện sang dark mode, ngôn ngữ tiếng Anh"
        ),
        DemoOutcome::AutoCommitted(_)
    ));

    if let DemoOutcome::AwaitingConfirmation(req, _) = run_cli_step(
        &mut gw,
        &mut parser,
        &mut session,
        "admin_01",
        "Cho anh Nam kế toán quyền duyệt đơn mua, đặt hạn mức duyệt 50 triệu",
    ) {
        let real = gw.execute_with_risk(&req, false, 0.85, "HIGH");
        assert!(real.valid);
        let rb = gw.rollback(real.audit_id.as_deref().unwrap()).unwrap();
        assert!(rb.success);
    } else {
        panic!("Expected AwaitingConfirmation");
    }

    assert!(matches!(
        run_cli_step(&mut gw, &mut parser, &mut session, "admin_01", "Cho anh A quyền duyệt đơn mua"),
        DemoOutcome::Clarification
    ));

    assert!(matches!(
        run_cli_step(
            &mut gw,
            &mut parser,
            &mut session,
            "admin_01",
            "Đặt hạn mức duyệt đơn mua cho anh Nam là 999 tỷ"
        ),
        DemoOutcome::Blocked
    ));

    println!("\n[CLI DEMO PASSED]");
}

fn test_cases_path() -> PathBuf {
    let local = PathBuf::from("tests/test_cases.json");
    if local.exists() {
        return local;
    }
    PathBuf::from("rust/tests/test_cases.json")
}

#[derive(Deserialize)]
struct BatchTestCase {
    id: String,
    category: String,
    actor_id: String,
    command: String,
    expected_outcome: String,
    expected_group: String,
    expected_target: Option<String>,
    expected_diffs: Option<std::collections::HashMap<String, Value>>,
}

fn trunc_str(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else if max_chars > 1 {
        let mut out: String = chars[..max_chars - 1].iter().collect();
        out.push('~');
        out
    } else {
        chars[..max_chars].iter().collect()
    }
}

fn execute_batch_suite(path: &std::path::Path, use_live_jev: bool) -> (usize, usize, Vec<String>) {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("Không đọc được file test {:?}: {e}", path));
    let cases: Vec<BatchTestCase> = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("Lỗi parse JSON test file {:?}: {e}", path));

    let registry = load_registry(registry_path()).expect("Failed to load registry");
    let seed = create_mock_users(&registry);
    let store = SqliteStore::open_in_memory().expect("Failed to open SQLite memory DB");
    let mut gw = ErpGateway::with_sqlite(store, seed, registry.clone()).expect("Failed to init gateway");
    let mut parser = if use_live_jev {
        JevConfigParser::from_env(registry)
    } else {
        JevConfigParser::offline(registry)
    };

    let mut passed = 0usize;
    let total = cases.len();
    let mut failures: Vec<String> = Vec::new();

    println!("\n+-------+------------------------+------------------------+------------------------+--------+");
    println!("| ID    | Category               | Expected               | Actual                 | Result |");
    println!("+-------+------------------------+------------------------+------------------------+--------+");

    for tc in &cases {
        let mut session = Session::default();
        let user_refs: Vec<_> = gw.users.values().collect();
        let (group, parse_res, _) =
            parser.parse_command(&tc.command, &tc.actor_id, &user_refs, &mut session, None);

        let actual_group = match group {
            gateway::OperationGroup::Permission => "PERMISSION",
            gateway::OperationGroup::DataScope => "DATA_SCOPE",
            gateway::OperationGroup::Setting => "SETTING",
            gateway::OperationGroup::Mixed => "MIXED",
            gateway::OperationGroup::NeedsClarification => "NEEDS_CLARIFICATION",
            gateway::OperationGroup::Unsupported => "UNSUPPORTED",
        };

        let (actual_outcome, diffs_map, pending_req, risk_info) = match parse_res.status {
            ParseStatus::NeedsClarification => ("NEEDS_CLARIFICATION", None, None, None),
            ParseStatus::Unsupported => ("UNSUPPORTED", None, None, None),
            ParseStatus::Ready => {
                let req = GatewayRequest {
                    actor_id: tc.actor_id.clone(),
                    target_user_id: parse_res.target_user_id.clone().unwrap_or_default(),
                    raw_command: tc.command.clone(),
                    summary_vi: parse_res.summary_vi.clone(),
                    actions: parse_res.actions.clone(),
                };
                let mock_res = gw.execute(&req, true);
                let risk = parser.assess_risk_from_mock(&tc.command, &mock_res);
                if !mock_res.valid {
                    ("BLOCKED", None, None, Some(risk))
                } else if risk.requires_user_confirmation {
                    let map: std::collections::HashMap<String, Value> = mock_res
                        .diffs
                        .iter()
                        .map(|d| (d.key.clone(), d.new_value.clone()))
                        .collect();
                    ("AWAITING_CONFIRMATION", Some(map), Some(req), Some(risk))
                } else {
                    let real_res = gw.execute_with_risk(
                        &req,
                        false,
                        risk.risk_score,
                        &risk.risk_level.to_string(),
                    );
                    let map: std::collections::HashMap<String, Value> = real_res
                        .diffs
                        .iter()
                        .map(|d| (d.key.clone(), d.new_value.clone()))
                        .collect();
                    ("AUTO_COMMITTED", Some(map), None, Some(risk))
                }
            }
        };

        let mut ok = true;
        let mut reason = String::new();

        if actual_outcome != tc.expected_outcome {
            ok = false;
            reason.push_str(&format!(
                "outcome {} != {} (summary={:?}, clarify={:?}); ",
                actual_outcome, tc.expected_outcome, parse_res.summary_vi, parse_res.clarification_question
            ));
        }
        if actual_group != tc.expected_group {
            ok = false;
            reason.push_str(&format!("group {} != {}; ", actual_group, tc.expected_group));
        }
        if let Some(exp_target) = &tc.expected_target {
            if parse_res.target_user_id.as_deref() != Some(exp_target.as_str()) {
                ok = false;
                reason.push_str(&format!(
                    "target {:?} != {}; ",
                    parse_res.target_user_id, exp_target
                ));
            }
        }
        if let Some(exp_diffs) = &tc.expected_diffs {
            if let Some(got_map) = &diffs_map {
                for (k, exp_v) in exp_diffs {
                    if got_map.get(k) != Some(exp_v) {
                        ok = false;
                        reason.push_str(&format!("diff[{k}]={:?} != {exp_v}; ", got_map.get(k)));
                    }
                }
            } else {
                ok = false;
                reason.push_str("missing diffs; ");
            }
        }

        // Simulate user confirmation for AWAITING_CONFIRMATION so sequential state updates for later TCs
        if let (Some(req), Some(risk)) = (pending_req, risk_info) {
            if actual_outcome == "AWAITING_CONFIRMATION" {
                let _ = gw.execute_with_risk(&req, false, risk.risk_score, &risk.risk_level.to_string());
            }
        }

        let status_label = if ok {
            passed += 1;
            "PASS"
        } else {
            failures.push(format!("{} ({}): {}", tc.id, tc.command, reason));
            "FAIL"
        };

        println!(
            "| {:<5} | {:<22} | {:<22} | {:<22} | {:<6} |",
            tc.id,
            trunc_str(&tc.category, 22),
            trunc_str(&tc.expected_outcome, 22),
            trunc_str(actual_outcome, 22),
            status_label
        );
    }

    println!("+-------+------------------------+------------------------+------------------------+--------+");
    println!(
        "SUMMARY: {}/{} passed ({:.1}%)\n",
        passed,
        total,
        (passed as f64 / total.max(1) as f64) * 100.0
    );
    (passed, total, failures)
}

fn main() {
    let _ = dotenvy::from_path("../.env");
    let _ = dotenvy::dotenv();

    if std::env::args().any(|a| a == "--demo") {
        run_cli_demo();
    } else if std::env::args().any(|a| a == "--batch") {
        let (_passed, _total, failures) = execute_batch_suite(&test_cases_path(), true);
        if !failures.is_empty() {
            for f in &failures {
                eprintln!("FAIL: {f}");
            }
            std::process::exit(1);
        }
    } else {
        run_web_server();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_sqlite_gateway_mock_then_commit_and_rollback() {
        let registry = load_registry(registry_path()).unwrap();
        let seed = create_mock_users(&registry);
        let store = SqliteStore::open_in_memory().unwrap();
        let mut gw = ErpGateway::with_sqlite(store, seed, registry.clone()).unwrap();
        let mut parser = JevConfigParser::offline(registry);
        let mut session = Session::default();

        // Low-risk setting -> auto-committed to SQLite
        let out_low = run_cli_step(
            &mut gw,
            &mut parser,
            &mut session,
            "admin_01",
            "Cấu hình cho anh Nam: dark mode và ngôn ngữ tiếng Anh",
        );
        assert!(matches!(out_low, DemoOutcome::AutoCommitted(_)));
        let reloaded = gw.db.load_users().unwrap();
        assert_eq!(reloaded["user_nam"].config["ui.theme"], json!("dark"));

        // High-risk permission -> mock=true does NOT mutate SQLite until confirmed
        let out_high = run_cli_step(
            &mut gw,
            &mut parser,
            &mut session,
            "admin_01",
            "Cho anh Nam kế toán quyền duyệt đơn mua, đặt hạn mức duyệt 50 triệu",
        );
        match out_high {
            DemoOutcome::AwaitingConfirmation(req, _) => {
                let reloaded_before = gw.db.load_users().unwrap();
                assert_eq!(
                    reloaded_before["user_nam"].config["purchasing.order.approve"],
                    json!(false)
                );

                let real = gw.execute_with_risk(&req, false, 0.85, "HIGH");
                let reloaded_after = gw.db.load_users().unwrap();
                assert_eq!(
                    reloaded_after["user_nam"].config["purchasing.order.approve"],
                    json!(true)
                );

                gw.rollback(real.audit_id.as_deref().unwrap()).unwrap();
                let reloaded_rb = gw.db.load_users().unwrap();
                assert_eq!(
                    reloaded_rb["user_nam"].config["purchasing.order.approve"],
                    json!(false)
                );
            }
            _ => panic!("Expected AwaitingConfirmation"),
        }
    }

    #[test]
    fn test_conversation_context_and_value_reply() {
        let registry = load_registry(registry_path()).unwrap();
        let store = SqliteStore::open_in_memory().unwrap();
        let mut gw = ErpGateway::with_sqlite(
            store,
            create_mock_users(&registry),
            load_registry(registry_path()).unwrap(),
        )
        .unwrap();
        let mut parser = JevConfigParser::offline(registry);
        let mut session = Session::default();

        // Message 1: target only -> remembers the target, asks what to change
        let out1 = run_cli_step(&mut gw, &mut parser, &mut session, "admin_01", "cho anh Nam");
        assert!(matches!(out1, DemoOutcome::Clarification));

        // Message 2: setting only -> target from conversation
        let out2 = run_cli_step(
            &mut gw,
            &mut parser,
            &mut session,
            "admin_01",
            "bật dark mode",
        );
        assert!(matches!(out2, DemoOutcome::AutoCommitted(_)));
        let reloaded = gw.db.load_users().unwrap();
        assert_eq!(reloaded["user_nam"].config["ui.theme"], json!("dark"));

        // Setting without a value -> asks, then the reply fills it
        let out3 = run_cli_step(
            &mut gw,
            &mut parser,
            &mut session,
            "admin_01",
            "đặt hạn mức duyệt cho anh Nam",
        );
        assert!(matches!(out3, DemoOutcome::Clarification));
        let out4 = run_cli_step(&mut gw, &mut parser, &mut session, "admin_01", "30 triệu");
        match out4 {
            DemoOutcome::AwaitingConfirmation(req, risk) => {
                assert!(risk.risk_score >= 0.5, "limit change should need confirmation");
                // Mock stopped before SQLite; confirm then check the DB
                assert!(gw.db.load_users().unwrap()["user_nam"].config["purchasing.approval_limit"]
                    != json!(30_000_000));
                let real = gw.execute_with_risk(&req, false, risk.risk_score, &risk.risk_level.to_string());
                assert!(real.valid);
            }
            other => panic!("expected confirmation for the limit change, got {other:?}"),
        }
        let reloaded = gw.db.load_users().unwrap();
        assert_eq!(reloaded["user_nam"].config["purchasing.approval_limit"], json!(30_000_000));
    }

    #[test]
    fn test_batch_cases_from_json_file() {
        let (passed, total, failures) = execute_batch_suite(&test_cases_path(), false);
        assert!(
            failures.is_empty(),
            "Batch test failed ({passed}/{total}):\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn test_user_crud_sqlite() {
        let registry = load_registry(registry_path()).unwrap();
        let seed = create_mock_users(&registry);
        let store = SqliteStore::open_in_memory().unwrap();
        let mut gw = ErpGateway::with_sqlite(store, seed, registry).unwrap();

        // Create
        let created = gw
            .create_user(
                "admin_01",
                "user_test_01",
                "Nguyễn Văn Test",
                vec!["anh Test".into()],
                "Nhân viên",
                "SALES",
                "STAFF",
            )
            .unwrap();
        assert_eq!(created.user_id, "user_test_01");
        assert!(gw.db.load_users().unwrap().contains_key("user_test_01"));

        // Update
        let updated = gw
            .update_user(
                "admin_01",
                "user_test_01",
                "Nguyễn Văn Test (Updated)",
                vec!["anh Test".into(), "Test".into()],
                "Trưởng nhóm",
                "PURCHASING",
                "PURCHASING_MANAGER",
            )
            .unwrap();
        assert_eq!(updated.system_role, "PURCHASING_MANAGER");
        assert_eq!(
            gw.db.load_users().unwrap()["user_test_01"].full_name,
            "Nguyễn Văn Test (Updated)"
        );

        // Non-admin cannot delete
        assert!(gw.delete_user("staff_01", "user_test_01").is_err());

        // Delete
        gw.delete_user("admin_01", "user_test_01").unwrap();
        assert!(!gw.db.load_users().unwrap().contains_key("user_test_01"));
    }

    #[test]
    fn test_text_user_crud_create_update_delete() {
        let registry = load_registry(registry_path()).unwrap();
        let seed = create_mock_users(&registry);
        let store = SqliteStore::open_in_memory().unwrap();
        let mut gw = ErpGateway::with_sqlite(store, seed, registry).unwrap();
        let mut pending = HashMap::new();

        // 1. Text CREATE
        let r1 = try_user_crud_text(
            &gw,
            "admin_01",
            "Thêm người dùng Trần Minh Huy phòng kế toán",
            None,
            &mut pending,
        )
        .unwrap();
        assert_eq!(r1["status"], "AWAITING_CONFIRMATION");
        let p1 = r1["pending_id"].as_str().unwrap().to_string();
        if let PendingOp::CreateUser {
            actor_id,
            user_id,
            full_name,
            aliases,
            title,
            department,
            system_role,
        } = pending.remove(&p1).unwrap().op
        {
            gw.create_user(&actor_id, &user_id, &full_name, aliases, &title, &department, &system_role)
                .unwrap();
        }
        assert!(gw.users.contains_key("user_huy"));

        // 2. Text UPDATE
        let r2 = try_user_crud_text(
            &gw,
            "admin_01",
            "Đổi tên user_huy thành Trần Minh Huy VIP",
            None,
            &mut pending,
        )
        .unwrap();
        assert_eq!(r2["status"], "AWAITING_CONFIRMATION");
        let p2 = r2["pending_id"].as_str().unwrap().to_string();
        if let PendingOp::UpdateUser {
            actor_id,
            user_id,
            full_name,
            aliases,
            title,
            department,
            system_role,
        } = pending.remove(&p2).unwrap().op
        {
            gw.update_user(&actor_id, &user_id, &full_name, aliases, &title, &department, &system_role)
                .unwrap();
        }
        assert_eq!(gw.users["user_huy"].full_name, "Trần Minh Huy VIP");

        // 3. Text DELETE (both explicit and natural phrasing like "Xóa user_huy đi")
        let r_nat = try_user_crud_text(&gw, "admin_01", "Xóa anh Nam đi giúp mình", None, &mut pending).unwrap();
        assert_eq!(r_nat["status"], "AWAITING_CONFIRMATION");
        assert_eq!(r_nat["diffs"][0]["key"], "users.user_nam");

        let r3 = try_user_crud_text(&gw, "admin_01", "Xóa user_huy", None, &mut pending).unwrap();
        assert_eq!(r3["status"], "AWAITING_CONFIRMATION");
        let p3 = r3["pending_id"].as_str().unwrap().to_string();
        if let PendingOp::DeleteUser { actor_id, user_id } = pending.remove(&p3).unwrap().op {
            gw.delete_user(&actor_id, &user_id).unwrap();
        }
        assert!(!gw.users.contains_key("user_huy"));
    }

    #[test]
    fn test_auto_fill_suggestions() {
        let registry = load_registry(registry_path()).unwrap();
        let seed = create_mock_users(&registry);
        let store = SqliteStore::open_in_memory().unwrap();
        let gw = ErpGateway::with_sqlite(store, seed, registry.clone()).unwrap();
        let mut parser = JevConfigParser::offline(registry);
        let mut session = Session::default();
        let user_refs: Vec<_> = gw.users.values().collect();

        // Missing value for approval_limit -> suggests 50 triệu + presets
        let (_, pr, _) = parser.parse_command("đặt hạn mức duyệt cho anh Nam", "admin_01", &user_refs, &mut session, None);
        let af = build_auto_fill(&gw, &session, &pr, "đặt hạn mức duyệt cho anh Nam");
        assert!(af["draft_text"].as_str().unwrap().contains("50 triệu"));
        assert!(!af["quick_options"].as_array().unwrap().is_empty());

        // Ambiguous target ("anh A") -> suggests candidate chips
        let mut session2 = Session::default();
        let (_, pr2, _) = parser.parse_command("Cho anh A quyền duyệt đơn mua", "admin_01", &user_refs, &mut session2, None);
        let af2 = build_auto_fill(&gw, &session2, &pr2, "Cho anh A quyền duyệt đơn mua");
        assert_eq!(af2["quick_options"].as_array().unwrap().len(), 2);
    }
}
