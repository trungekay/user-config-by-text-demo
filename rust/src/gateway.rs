use std::collections::{BTreeMap, HashMap};

use chrono::Utc;
use serde_json::Value;
use uuid::Uuid;

use crate::db::SqliteStore;
use crate::models::{
    AuditLogEntry, ConfigAction, ConfigRegistry, DiffItem, JevParseResult, ParseStatus,
    RollbackResponse, UserRecord,
};
use crate::validator::ConfigValidator;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationGroup {
    Permission,
    DataScope,
    Setting,
    Mixed,
    NeedsClarification,
    Unsupported,
}

impl std::fmt::Display for OperationGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Permission => write!(f, "PERMISSION (Phân quyền)"),
            Self::DataScope => write!(f, "DATA_SCOPE (Phạm vi dữ liệu)"),
            Self::Setting => write!(f, "SETTING (Set thông tin / Cài đặt)"),
            Self::Mixed => write!(f, "MIXED (Phân quyền + Setting)"),
            Self::NeedsClarification => write!(f, "NEEDS_CLARIFICATION"),
            Self::Unsupported => write!(f, "UNSUPPORTED"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Low => write!(f, "LOW"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::High => write!(f, "HIGH"),
            Self::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GatewayRequest {
    pub actor_id: String,
    pub target_user_id: String,
    pub raw_command: String,
    pub summary_vi: String,
    pub actions: Vec<ConfigAction>,
}

#[derive(Debug, Clone)]
pub struct GatewayResult {
    pub tx_id: String,
    pub mock: bool,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub diffs: Vec<DiffItem>,
    pub sensitive_touched: bool,
    pub resulting_config: Option<BTreeMap<String, Value>>,
    pub audit_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RiskAssessment {
    pub risk_score: f64,
    pub risk_level: RiskLevel,
    pub jev_noul_probability: Option<f64>,
    pub reasons: Vec<String>,
    pub requires_user_confirmation: bool,
}

pub struct ErpGateway {
    pub db: SqliteStore,
    pub users: HashMap<String, UserRecord>,
    pub registry: ConfigRegistry,
    pub validator: ConfigValidator,
    pub audit_logs: Vec<AuditLogEntry>,
    pub audit_risk_meta: HashMap<String, (f64, String)>,
}

impl ErpGateway {
    pub fn with_sqlite(
        db: SqliteStore,
        seed_users: HashMap<String, UserRecord>,
        registry: ConfigRegistry,
    ) -> Result<Self, String> {
        db.seed_users_if_empty(&seed_users)?;
        let users = db.load_users()?;
        let loaded_audits = db.load_audit_logs()?;
        let mut audit_logs = Vec::with_capacity(loaded_audits.len());
        let mut audit_risk_meta = HashMap::new();
        for (entry, score, level) in loaded_audits {
            audit_risk_meta.insert(entry.audit_id.clone(), (score, level));
            audit_logs.push(entry);
        }
        let validator = ConfigValidator::new(&registry);
        Ok(Self {
            db,
            users,
            registry,
            validator,
            audit_logs,
            audit_risk_meta,
        })
    }

    pub fn execute(&mut self, req: &GatewayRequest, mock: bool) -> GatewayResult {
        self.execute_with_risk(req, mock, 0.0, "LOW")
    }

    pub fn execute_with_risk(
        &mut self,
        req: &GatewayRequest,
        mock: bool,
        risk_score: f64,
        risk_level: &str,
    ) -> GatewayResult {
        let tx_id = format!(
            "{}_{}",
            if mock { "mock" } else { "real" },
            &Uuid::new_v4().simple().to_string()[..8]
        );

        let Some(actor) = self.users.get(&req.actor_id).cloned() else {
            return GatewayResult {
                tx_id,
                mock,
                valid: false,
                errors: vec![format!("Actor '{}' không tồn tại.", req.actor_id)],
                warnings: vec![],
                diffs: vec![],
                sensitive_touched: false,
                resulting_config: None,
                audit_id: None,
            };
        };

        let parse_res = JevParseResult {
            status: ParseStatus::Ready,
            target_user_id: Some(req.target_user_id.clone()),
            candidate_user_ids: vec![req.target_user_id.clone()],
            actions: req.actions.clone(),
            clarification_question: None,
            summary_vi: req.summary_vi.clone(),
            clarification_kind: None,
            target_from_context: false,
            notes: vec![],
        };

        let target_ref = self.users.get(&req.target_user_id);
        let validation =
            self.validator
                .validate_and_diff(&parse_res, &actor, target_ref, &self.users);

        if !validation.valid {
            return GatewayResult {
                tx_id,
                mock,
                valid: false,
                errors: validation.errors,
                warnings: validation.warnings,
                diffs: validation.diffs,
                sensitive_touched: validation.requires_confirmation,
                resulting_config: None,
                audit_id: None,
            };
        }

        if mock {
            // Mock mode: simulate mutations on a cloned config without touching real self.users
            let mut simulated = self
                .users
                .get(&req.target_user_id)
                .map(|u| u.config.clone())
                .unwrap_or_default();
            for d in &validation.diffs {
                simulated.insert(d.key.clone(), d.new_value.clone());
            }
            return GatewayResult {
                tx_id,
                mock: true,
                valid: true,
                errors: vec![],
                warnings: validation.warnings,
                diffs: validation.diffs,
                sensitive_touched: validation.requires_confirmation,
                resulting_config: Some(simulated),
                audit_id: None,
            };
        }

        // Real mode (mock == false): mutate real user table + persist to SQLite + write audit log
        let target_user = self.users.get_mut(&req.target_user_id).unwrap();
        let snapshot = target_user.config.clone();
        for d in &validation.diffs {
            target_user.config.insert(d.key.clone(), d.new_value.clone());
        }
        let final_cfg = target_user.config.clone();
        let _ = self.db.update_user_config(&req.target_user_id, &final_cfg);

        let audit_id = format!("audit_{}", &Uuid::new_v4().simple().to_string()[..8]);
        let entry = AuditLogEntry {
            audit_id: audit_id.clone(),
            patch_id: tx_id.clone(),
            timestamp: Utc::now().to_rfc3339(),
            actor_id: req.actor_id.clone(),
            target_user_id: req.target_user_id.clone(),
            raw_command: req.raw_command.clone(),
            summary_vi: req.summary_vi.clone(),
            changes: validation.diffs.clone(),
            rollback_snapshot: snapshot,
            rolled_back: false,
            rolled_back_at: None,
        };
        let _ = self.db.insert_audit_log(&entry, risk_score, risk_level);
        self.audit_risk_meta
            .insert(audit_id.clone(), (risk_score, risk_level.to_string()));
        self.audit_logs.insert(0, entry);

        GatewayResult {
            tx_id,
            mock: false,
            valid: true,
            errors: vec![],
            warnings: validation.warnings,
            diffs: validation.diffs,
            sensitive_touched: validation.requires_confirmation,
            resulting_config: Some(final_cfg),
            audit_id: Some(audit_id),
        }
    }

    pub fn rollback(&mut self, audit_id: &str) -> Result<RollbackResponse, String> {
        let entry = self
            .audit_logs
            .iter_mut()
            .find(|e| e.audit_id == audit_id)
            .ok_or_else(|| format!("Không tìm thấy audit_id '{}'.", audit_id))?;

        if entry.rolled_back {
            return Err(format!("Audit '{}' đã được hoàn tác trước đó.", audit_id));
        }

        let target = self
            .users
            .get_mut(&entry.target_user_id)
            .ok_or_else(|| format!("User '{}' không tồn tại.", entry.target_user_id))?;
        target.config = entry.rollback_snapshot.clone();
        let now = Utc::now().to_rfc3339();
        entry.rolled_back = true;
        entry.rolled_back_at = Some(now.clone());
        let _ = self.db.update_user_config(&entry.target_user_id, &target.config);
        let _ = self.db.mark_audit_rolled_back(audit_id, &now);

        Ok(RollbackResponse {
            success: true,
            audit_id: audit_id.to_string(),
            target_user_id: entry.target_user_id.clone(),
            restored_config: target.config.clone(),
            message: format!(
                "Đã rollback cấu hình của {} ({}) về trước audit '{}'.",
                target.full_name, target.user_id, audit_id
            ),
        })
    }

    pub fn create_user(
        &mut self,
        actor_id: &str,
        user_id: &str,
        full_name: &str,
        aliases: Vec<String>,
        title: &str,
        department: &str,
        system_role: &str,
    ) -> Result<UserRecord, String> {
        let actor = self
            .users
            .get(actor_id)
            .ok_or_else(|| format!("Actor '{actor_id}' không tồn tại."))?;
        if actor.system_role != "ERP_ADMIN" {
            return Err("Chỉ ERP_ADMIN mới được tạo người dùng mới.".into());
        }
        let uid = user_id.trim();
        if uid.is_empty() || self.users.contains_key(uid) {
            return Err(format!("user_id '{uid}' không hợp lệ hoặc đã tồn tại."));
        }
        let mut cfg = BTreeMap::new();
        for item in &self.registry.configs {
            cfg.insert(item.key.clone(), item.default.clone());
        }
        cfg.insert("role.system_role".into(), Value::String(system_role.to_string()));
        let user = UserRecord {
            user_id: uid.to_string(),
            full_name: full_name.trim().to_string(),
            aliases,
            title: title.trim().to_string(),
            department: department.trim().to_string(),
            system_role: system_role.to_string(),
            config: cfg,
        };
        self.db.insert_user(&user)?;
        self.users.insert(uid.to_string(), user.clone());
        Ok(user)
    }

    pub fn update_user(
        &mut self,
        actor_id: &str,
        user_id: &str,
        full_name: &str,
        aliases: Vec<String>,
        title: &str,
        department: &str,
        system_role: &str,
    ) -> Result<UserRecord, String> {
        let actor_role = self
            .users
            .get(actor_id)
            .map(|a| a.system_role.clone())
            .ok_or_else(|| format!("Actor '{actor_id}' không tồn tại."))?;
        if actor_role != "ERP_ADMIN" {
            return Err("Chỉ ERP_ADMIN mới được sửa hồ sơ người dùng.".into());
        }
        let user = self
            .users
            .get_mut(user_id)
            .ok_or_else(|| format!("User '{user_id}' không tồn tại."))?;
        user.full_name = full_name.trim().to_string();
        user.aliases = aliases;
        user.title = title.trim().to_string();
        user.department = department.trim().to_string();
        user.system_role = system_role.to_string();
        user.config
            .insert("role.system_role".into(), Value::String(system_role.to_string()));
        self.db.update_user_profile(
            user_id,
            &user.full_name,
            &user.aliases,
            &user.title,
            &user.department,
            &user.system_role,
            &user.config,
        )?;
        Ok(user.clone())
    }

    pub fn delete_user(&mut self, actor_id: &str, user_id: &str) -> Result<String, String> {
        let actor = self
            .users
            .get(actor_id)
            .ok_or_else(|| format!("Actor '{actor_id}' không tồn tại."))?;
        if actor.system_role != "ERP_ADMIN" {
            return Err("Chỉ ERP_ADMIN mới được xóa người dùng.".into());
        }
        if actor_id == user_id {
            return Err("Không thể tự xóa chính tài khoản đang thao tác.".into());
        }
        if !self.users.contains_key(user_id) {
            return Err(format!("User '{user_id}' không tồn tại."));
        }
        self.db.delete_user(user_id)?;
        let removed = self.users.remove(user_id).unwrap();
        Ok(format!(
            "Đã xóa người dùng {} ({}) khỏi SQLite.",
            removed.full_name, removed.user_id
        ))
    }
}
