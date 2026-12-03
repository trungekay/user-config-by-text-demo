use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PatchOp {
    Set,
    AddItems,
    RemoveItems,
    Reset,
    CopyFrom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParseStatus {
    Ready,
    NeedsClarification,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigAction {
    pub key: String,
    pub op: PatchOp,
    pub value: Option<Value>,
    pub source_user_id: Option<String>,
    pub reason: Option<String>,
    /// Who produced the action: "rule" (keyword parser) or "jev" (model inference).
    #[serde(default)]
    pub origin: String,
}

/// Why the parser needs a reply before it can build a preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClarificationKind {
    /// The target user is missing or ambiguous.
    Target,
    /// The target is known but no change was recognised.
    Action,
    /// A setting was recognised but its value is missing.
    Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JevParseResult {
    pub status: ParseStatus,
    pub target_user_id: Option<String>,
    pub candidate_user_ids: Vec<String>,
    pub actions: Vec<ConfigAction>,
    pub clarification_question: Option<String>,
    pub summary_vi: String,
    /// Set when status is NeedsClarification.
    pub clarification_kind: Option<ClarificationKind>,
    /// True when the target came from the conversation instead of this message.
    pub target_from_context: bool,
    /// Parts of the message the parser could not read and left out.
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffItem {
    pub key: String,
    pub group: String,
    pub op: PatchOp,
    pub old_value: Value,
    pub new_value: Value,
    pub sensitive: bool,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub diffs: Vec<DiffItem>,
    pub requires_confirmation: bool,
}

#[derive(Debug, Clone)]
pub struct ConfigPreviewResponse {
    pub patch_id: String,
    pub status: ParseStatus,
    pub actor_id: String,
    pub target_user_id: Option<String>,
    pub target_user_name: Option<String>,
    pub raw_command: String,
    pub summary_vi: String,
    pub clarification_question: Option<String>,
    pub actions: Vec<ConfigAction>,
    pub diffs: Vec<DiffItem>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub requires_confirmation: bool,
    pub can_apply: bool,
}

#[derive(Debug, Clone)]
pub struct AuditLogEntry {
    pub audit_id: String,
    pub patch_id: String,
    pub timestamp: String,
    pub actor_id: String,
    pub target_user_id: String,
    pub raw_command: String,
    pub summary_vi: String,
    pub changes: Vec<DiffItem>,
    pub rollback_snapshot: BTreeMap<String, Value>,
    pub rolled_back: bool,
    pub rolled_back_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ApplyResponse {
    pub success: bool,
    pub audit_id: String,
    pub patch_id: String,
    pub target_user_id: String,
    pub applied_changes: Vec<DiffItem>,
    pub current_config: BTreeMap<String, Value>,
}

#[derive(Debug, Clone)]
pub struct RollbackResponse {
    pub success: bool,
    pub audit_id: String,
    pub target_user_id: String,
    pub restored_config: BTreeMap<String, Value>,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigSchemaItem {
    pub key: String,
    pub group: String,
    #[serde(rename = "type")]
    pub value_type: String,
    pub default: Value,
    pub options: Option<Vec<String>>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub unit: Option<String>,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub required_actor_roles: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Vietnamese keyword hints for the free-text parser; absent means JEV-only.
    #[serde(default)]
    pub parse: Option<ParseHint>,
}

/// Keyword hints attached to one registry key. Keywords are matched after
/// accent stripping and lowercasing, on word boundaries.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ParseHint {
    /// Phrases that mean "this key is being talked about".
    #[serde(default)]
    pub subjects: Vec<String>,
    /// Option value to the phrases that name it.
    #[serde(default)]
    pub values: BTreeMap<String, Vec<String>>,
    /// A value phrase alone (without a subject) already addresses this key.
    #[serde(default)]
    pub value_implies_subject: bool,
    /// Value phrases that are too short to trust without a subject nearby.
    #[serde(default)]
    pub short_codes: Vec<String>,
    /// How to read a number: "money", "minutes", "hours" or "ratio".
    #[serde(default)]
    pub number: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigRegistry {
    pub version: String,
    pub description: String,
    pub configs: Vec<ConfigSchemaItem>,
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub user_id: String,
    pub full_name: String,
    pub aliases: Vec<String>,
    pub title: String,
    pub department: String,
    pub system_role: String,
    pub config: BTreeMap<String, Value>,
}
