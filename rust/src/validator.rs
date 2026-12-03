use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::models::{
    ConfigRegistry, ConfigSchemaItem, DiffItem, JevParseResult, ParseStatus, PatchOp, UserRecord,
    ValidationResult,
};

pub struct ConfigValidator {
    registry_map: HashMap<String, ConfigSchemaItem>,
}

impl ConfigValidator {
    pub fn new(registry: &ConfigRegistry) -> Self {
        let mut registry_map = HashMap::new();
        for item in &registry.configs {
            registry_map.insert(item.key.clone(), item.clone());
        }
        Self { registry_map }
    }

    pub fn validate_and_diff(
        &self,
        parse_result: &JevParseResult,
        actor: &UserRecord,
        target_user: Option<&UserRecord>,
        all_users: &HashMap<String, UserRecord>,
    ) -> ValidationResult {
        if parse_result.status != ParseStatus::Ready {
            return ValidationResult {
                valid: false,
                errors: vec![],
                warnings: vec![],
                diffs: vec![],
                requires_confirmation: false,
            };
        }

        let Some(target) = target_user else {
            return ValidationResult {
                valid: false,
                errors: vec!["Không tìm thấy người dùng mục tiêu (target_user_id không hợp lệ).".into()],
                warnings: vec![],
                diffs: vec![],
                requires_confirmation: false,
            };
        };

        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let mut diffs = Vec::new();
        let mut requires_confirmation = false;
        let mut simulated_cfg: BTreeMap<String, Value> = target.config.clone();

        for action in &parse_result.actions {
            let Some(schema) = self.registry_map.get(&action.key) else {
                errors.push(format!("Key cấu hình '{}' không tồn tại trong registry.", action.key));
                continue;
            };

            if !schema.required_actor_roles.is_empty()
                && !schema.required_actor_roles.contains(&actor.system_role)
            {
                errors.push(format!(
                    "Không đủ thẩm quyền: vai trò '{}' của actor '{}' không được phép sửa '{}'. Yêu cầu: {:?}",
                    actor.system_role, actor.user_id, action.key, schema.required_actor_roles
                ));
                continue;
            }

            if action.key == "role.system_role"
                && action.op == PatchOp::Set
                && action.value.as_ref().and_then(|v| v.as_str()) == Some("ERP_ADMIN")
                && actor.system_role != "ERP_ADMIN"
            {
                errors.push("Chống leo thang đặc quyền: chỉ ERP_ADMIN mới được gán vai trò ERP_ADMIN.".into());
                continue;
            }

            let old_val = simulated_cfg
                .get(&action.key)
                .cloned()
                .unwrap_or_else(|| schema.default.clone());

            let new_val = match action.op {
                PatchOp::Reset => schema.default.clone(),
                PatchOp::CopyFrom => {
                    let Some(src_id) = action.source_user_id.as_deref() else {
                        errors.push(format!("COPY_FROM cho '{}' thiếu source_user_id.", action.key));
                        continue;
                    };
                    let Some(src_user) = all_users.get(src_id) else {
                        errors.push(format!("COPY_FROM cho '{}': không tìm thấy user nguồn '{}'.", action.key, src_id));
                        continue;
                    };
                    src_user
                        .config
                        .get(&action.key)
                        .cloned()
                        .unwrap_or_else(|| schema.default.clone())
                }
                PatchOp::AddItems | PatchOp::RemoveItems => {
                    if schema.value_type != "string_array" {
                        errors.push(format!(
                            "Thao tác {:?} chỉ áp dụng cho kiểu string_array, nhưng '{}' có kiểu '{}'.",
                            action.op, action.key, schema.value_type
                        ));
                        continue;
                    }
                    let items: Vec<String> = match &action.value {
                        Some(Value::Array(arr)) => arr
                            .iter()
                            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                            .collect(),
                        Some(Value::String(s)) => vec![s.clone()],
                        _ => {
                            errors.push(format!("Giá trị cho '{}' phải là mảng chuỗi.", action.key));
                            continue;
                        }
                    };
                    if let Some(opts) = &schema.options {
                        let invalid: Vec<&String> = items.iter().filter(|x| !opts.contains(x)).collect();
                        if !invalid.is_empty() {
                            errors.push(format!(
                                "Giá trị {:?} không hợp lệ cho '{}'. Cho phép: {:?}.",
                                invalid, action.key, opts
                            ));
                            continue;
                        }
                    }
                    let mut base: Vec<String> = old_val
                        .as_array()
                        .map(|a| a.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
                        .unwrap_or_default();
                    if action.op == PatchOp::AddItems {
                        for item in items {
                            if !base.contains(&item) {
                                base.push(item);
                            }
                        }
                    } else {
                        base.retain(|x| !items.contains(x));
                    }
                    Value::Array(base.into_iter().map(Value::String).collect())
                }
                PatchOp::Set => {
                    let Some(val) = &action.value else {
                        errors.push(format!("Thao tác SET cho '{}' thiếu giá trị.", action.key));
                        continue;
                    };
                    match schema.value_type.as_str() {
                        "boolean" => {
                            if !val.is_boolean() {
                                errors.push(format!("'{}' yêu cầu kiểu boolean.", action.key));
                                continue;
                            }
                            val.clone()
                        }
                        "number" => {
                            let Some(num) = val.as_f64() else {
                                errors.push(format!("'{}' yêu cầu kiểu số (number).", action.key));
                                continue;
                            };
                            if let Some(min) = schema.min {
                                if num < min {
                                    errors.push(format!(
                                        "Giá trị {} cho '{}' nhỏ hơn giới hạn tối thiểu ({}).",
                                        num, action.key, min
                                    ));
                                    continue;
                                }
                            }
                            if let Some(max) = schema.max {
                                if num > max {
                                    errors.push(format!(
                                        "Giá trị {} cho '{}' vượt quá giới hạn tối đa cho phép ({}).",
                                        format_num(num),
                                        action.key,
                                        format_num(max)
                                    ));
                                    continue;
                                }
                            }
                            val.clone()
                        }
                        "string" => {
                            let Some(s) = val.as_str() else {
                                errors.push(format!("'{}' yêu cầu kiểu chuỗi (string).", action.key));
                                continue;
                            };
                            if let Some(opts) = &schema.options {
                                if !opts.iter().any(|o| o == s) {
                                    errors.push(format!(
                                        "Giá trị '{}' không hợp lệ cho '{}'. Cho phép: {:?}.",
                                        s, action.key, opts
                                    ));
                                    continue;
                                }
                            }
                            val.clone()
                        }
                        "string_array" => {
                            let Some(arr) = val.as_array() else {
                                errors.push(format!("'{}' yêu cầu mảng chuỗi.", action.key));
                                continue;
                            };
                            if let Some(opts) = &schema.options {
                                let invalid: Vec<String> = arr
                                    .iter()
                                    .filter_map(|v| v.as_str())
                                    .filter(|s| !opts.iter().any(|o| o == s))
                                    .map(ToOwned::to_owned)
                                    .collect();
                                if !invalid.is_empty() {
                                    errors.push(format!(
                                        "Giá trị {:?} không hợp lệ cho '{}'. Cho phép: {:?}.",
                                        invalid, action.key, opts
                                    ));
                                    continue;
                                }
                            }
                            val.clone()
                        }
                        _ => val.clone(),
                    }
                }
            };

            // Nothing changes: not an update, just noise — left out of the diffs.
            if old_val == new_val {
                warnings.push(format!("'{}' đã ở trạng thái này, không thay đổi.", action.key));
                continue;
            }

            simulated_cfg.insert(action.key.clone(), new_val.clone());

            if schema.sensitive && old_val != new_val {
                requires_confirmation = true;
            }

            diffs.push(DiffItem {
                key: action.key.clone(),
                group: schema.group.clone(),
                op: action.op.clone(),
                old_value: old_val,
                new_value: new_val,
                sensitive: schema.sensitive,
                description: schema.description.clone(),
            });
        }

        ValidationResult {
            valid: errors.is_empty(),
            errors,
            warnings,
            diffs,
            requires_confirmation,
        }
    }
}

fn format_num(v: f64) -> String {
    if v.fract() == 0.0 {
        let s = format!("{:.0}", v);
        let bytes: Vec<char> = s.chars().rev().collect();
        let mut out = String::new();
        for (i, ch) in bytes.iter().enumerate() {
            if i > 0 && i % 3 == 0 && *ch != '-' {
                out.push(',');
            }
            out.push(*ch);
        }
        out.chars().rev().collect()
    } else {
        v.to_string()
    }
}
