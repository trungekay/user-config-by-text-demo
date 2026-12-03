use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use rusqlite::{params, Connection};
use serde_json::Value;

use crate::models::{AuditLogEntry, DiffItem, UserRecord};

pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("SQLite open error: {e}"))?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("SQLite memory error: {e}"))?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), String> {
        self.conn
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    aliases_json TEXT NOT NULL,
                    title TEXT NOT NULL,
                    department TEXT NOT NULL,
                    system_role TEXT NOT NULL,
                    config_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    audit_id TEXT PRIMARY KEY,
                    patch_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    target_user_id TEXT NOT NULL,
                    raw_command TEXT NOT NULL,
                    summary_vi TEXT NOT NULL,
                    changes_json TEXT NOT NULL,
                    rollback_snapshot_json TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    risk_level TEXT NOT NULL DEFAULT 'LOW',
                    rolled_back INTEGER NOT NULL DEFAULT 0,
                    rolled_back_at TEXT
                );
                ",
            )
            .map_err(|e| format!("SQLite schema error: {e}"))?;
        Ok(())
    }

    pub fn seed_users_if_empty(&self, seed: &HashMap<String, UserRecord>) -> Result<(), String> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
            .map_err(|e| format!("SQLite count error: {e}"))?;
        if count > 0 {
            return Ok(());
        }

        for user in seed.values() {
            let aliases_json = serde_json::to_string(&user.aliases).map_err(|e| e.to_string())?;
            let config_json = serde_json::to_string(&user.config).map_err(|e| e.to_string())?;
            self.conn
                .execute(
                    "INSERT INTO users (user_id, full_name, aliases_json, title, department, system_role, config_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        user.user_id,
                        user.full_name,
                        aliases_json,
                        user.title,
                        user.department,
                        user.system_role,
                        config_json
                    ],
                )
                .map_err(|e| format!("SQLite insert user error: {e}"))?;
        }
        Ok(())
    }

    pub fn load_users(&self) -> Result<HashMap<String, UserRecord>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT user_id, full_name, aliases_json, title, department, system_role, config_json FROM users")
            .map_err(|e| format!("SQLite prepare error: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let user_id: String = row.get(0)?;
                let full_name: String = row.get(1)?;
                let aliases_json: String = row.get(2)?;
                let title: String = row.get(3)?;
                let department: String = row.get(4)?;
                let system_role: String = row.get(5)?;
                let config_json: String = row.get(6)?;
                Ok((user_id, full_name, aliases_json, title, department, system_role, config_json))
            })
            .map_err(|e| format!("SQLite query error: {e}"))?;

        let mut map = HashMap::new();
        for row in rows {
            let (user_id, full_name, aliases_json, title, department, system_role, config_json) =
                row.map_err(|e| format!("SQLite row error: {e}"))?;
            let aliases: Vec<String> = serde_json::from_str(&aliases_json).unwrap_or_default();
            let config: BTreeMap<String, Value> =
                serde_json::from_str(&config_json).unwrap_or_default();
            map.insert(
                user_id.clone(),
                UserRecord {
                    user_id,
                    full_name,
                    aliases,
                    title,
                    department,
                    system_role,
                    config,
                },
            );
        }
        Ok(map)
    }

    pub fn update_user_config(
        &self,
        user_id: &str,
        config: &BTreeMap<String, Value>,
    ) -> Result<(), String> {
        let config_json = serde_json::to_string(config).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "UPDATE users SET config_json = ?1 WHERE user_id = ?2",
                params![config_json, user_id],
            )
            .map_err(|e| format!("SQLite update user error: {e}"))?;
        Ok(())
    }

    pub fn insert_user(&self, user: &UserRecord) -> Result<(), String> {
        let aliases_json = serde_json::to_string(&user.aliases).map_err(|e| e.to_string())?;
        let config_json = serde_json::to_string(&user.config).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO users (user_id, full_name, aliases_json, title, department, system_role, config_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    user.user_id,
                    user.full_name,
                    aliases_json,
                    user.title,
                    user.department,
                    user.system_role,
                    config_json
                ],
            )
            .map_err(|e| format!("SQLite insert user error: {e}"))?;
        Ok(())
    }

    pub fn update_user_profile(
        &self,
        user_id: &str,
        full_name: &str,
        aliases: &[String],
        title: &str,
        department: &str,
        system_role: &str,
        config: &BTreeMap<String, Value>,
    ) -> Result<(), String> {
        let aliases_json = serde_json::to_string(aliases).map_err(|e| e.to_string())?;
        let config_json = serde_json::to_string(config).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "UPDATE users SET full_name = ?1, aliases_json = ?2, title = ?3, department = ?4, system_role = ?5, config_json = ?6 WHERE user_id = ?7",
                params![full_name, aliases_json, title, department, system_role, config_json, user_id],
            )
            .map_err(|e| format!("SQLite update profile error: {e}"))?;
        Ok(())
    }

    pub fn delete_user(&self, user_id: &str) -> Result<(), String> {
        let affected = self
            .conn
            .execute("DELETE FROM users WHERE user_id = ?1", params![user_id])
            .map_err(|e| format!("SQLite delete user error: {e}"))?;
        if affected == 0 {
            return Err(format!("User '{user_id}' không tồn tại trong SQLite."));
        }
        Ok(())
    }

    pub fn insert_audit_log(
        &self,
        entry: &AuditLogEntry,
        risk_score: f64,
        risk_level: &str,
    ) -> Result<(), String> {
        let changes_json = serde_json::to_string(&entry.changes).map_err(|e| e.to_string())?;
        let snapshot_json =
            serde_json::to_string(&entry.rollback_snapshot).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO audit_logs
                 (audit_id, patch_id, timestamp, actor_id, target_user_id, raw_command, summary_vi, changes_json, rollback_snapshot_json, risk_score, risk_level, rolled_back, rolled_back_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    entry.audit_id,
                    entry.patch_id,
                    entry.timestamp,
                    entry.actor_id,
                    entry.target_user_id,
                    entry.raw_command,
                    entry.summary_vi,
                    changes_json,
                    snapshot_json,
                    risk_score,
                    risk_level,
                    if entry.rolled_back { 1 } else { 0 },
                    entry.rolled_back_at
                ],
            )
            .map_err(|e| format!("SQLite insert audit error: {e}"))?;
        Ok(())
    }

    pub fn mark_audit_rolled_back(&self, audit_id: &str, rolled_back_at: &str) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE audit_logs SET rolled_back = 1, rolled_back_at = ?1 WHERE audit_id = ?2",
                params![rolled_back_at, audit_id],
            )
            .map_err(|e| format!("SQLite update audit error: {e}"))?;
        Ok(())
    }

    pub fn load_audit_logs(&self) -> Result<Vec<(AuditLogEntry, f64, String)>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT audit_id, patch_id, timestamp, actor_id, target_user_id, raw_command, summary_vi,
                        changes_json, rollback_snapshot_json, risk_score, risk_level, rolled_back, rolled_back_at
                 FROM audit_logs ORDER BY timestamp DESC",
            )
            .map_err(|e| format!("SQLite prepare audit error: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                let changes_json: String = row.get(7)?;
                let snapshot_json: String = row.get(8)?;
                let changes: Vec<DiffItem> = serde_json::from_str(&changes_json).unwrap_or_default();
                let rollback_snapshot: BTreeMap<String, Value> =
                    serde_json::from_str(&snapshot_json).unwrap_or_default();
                let rolled_back_int: i64 = row.get(11)?;
                let entry = AuditLogEntry {
                    audit_id: row.get(0)?,
                    patch_id: row.get(1)?,
                    timestamp: row.get(2)?,
                    actor_id: row.get(3)?,
                    target_user_id: row.get(4)?,
                    raw_command: row.get(5)?,
                    summary_vi: row.get(6)?,
                    changes,
                    rollback_snapshot,
                    rolled_back: rolled_back_int != 0,
                    rolled_back_at: row.get(12)?,
                };
                let risk_score: f64 = row.get(9)?;
                let risk_level: String = row.get(10)?;
                Ok((entry, risk_score, risk_level))
            })
            .map_err(|e| format!("SQLite query audit error: {e}"))?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r.map_err(|e| format!("SQLite audit row error: {e}"))?);
        }
        Ok(list)
    }
}
