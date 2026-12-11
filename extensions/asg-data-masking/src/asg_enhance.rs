use proxy_wasm::hostcalls;
use proxy_wasm::types::{Bytes, MapType};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const AI_LOG_PROPERTY: &str = "ai_log";
const EVENT_KEY: &str = "asg_data_masking_event";

fn default_category() -> String {
    "secret".to_string()
}
fn default_severity() -> String {
    "high".to_string()
}
// Actions are only alert/block. Masking is exclusively driven by
// replace_roles and is not an action value.
fn default_action() -> String {
    "alert".to_string()
}
fn default_block_code() -> u16 {
    403
}
fn default_block_message() -> String {
    "Sensitive data detected by asg-data-masking".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct AsgEnhanceConfig {
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_block_code")]
    pub block_code: u16,
    #[serde(default = "default_block_message")]
    pub block_message: String,
}

impl Default for AsgEnhanceConfig {
    fn default() -> Self {
        Self {
            category: default_category(),
            severity: default_severity(),
            action: default_action(),
            block_code: default_block_code(),
            block_message: default_block_message(),
        }
    }
}

impl AsgEnhanceConfig {
    pub fn is_block(&self) -> bool {
        self.action == "block"
    }

    // Anything that is not block is alert, so legacy configs carrying the
    // retired "mask" value never fall through to the deny_code branch.
    pub fn is_alert(&self) -> bool {
        self.action != "block"
    }

    pub fn score(&self) -> u32 {
        match self.severity.as_str() {
            "critical" => 90,
            "high" => 80,
            "medium" => 60,
            _ => 20,
        }
    }
}

fn request_header(name: &str) -> String {
    hostcalls::get_map_value(MapType::HttpRequestHeaders, name)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn read_ai_log() -> Value {
    let raw: Option<Bytes> = hostcalls::get_property(vec![AI_LOG_PROPERTY]).ok().flatten();
    let Some(raw) = raw else {
        return json!({});
    };
    let text = String::from_utf8_lossy(&raw);
    let plain: String = serde_json::from_str(&text).unwrap_or_else(|_| text.to_string());
    serde_json::from_str(&plain).unwrap_or_else(|_| json!({}))
}

fn write_ai_log(map: &Value) {
    let plain = map.to_string();
    let escaped = match serde_json::to_string(&plain) {
        Ok(value) => value,
        Err(_) => return,
    };
    if escaped.len() < 2 {
        return;
    }
    let payload = &escaped[1..escaped.len() - 1];
    if let Err(status) = hostcalls::set_property(vec![AI_LOG_PROPERTY], Some(payload.as_bytes())) {
        let _ = status;
    }
}

/// 事件处理动作口径：只有 block 是拦截，其余（含历史 mask 值）按告警展示。
/// 与前端 FIELD_META.detectMode 的 block / alert 取值一致。
fn detect_mode_for(blocked: bool) -> &'static str {
    if blocked { "block" } else { "alert" }
}

/// 构造脱敏安全事件。字段口径对齐 ai-pii-guard：
/// 命中片段与命中内容只写脱敏占位符，绝不把原始敏感数据落到 ai_log / 审计库；
/// reason 与 detect_mode 同源（均取自实际处置动作），避免详情页展示与处置不一致。
pub fn build_event(config: &AsgEnhanceConfig, direction: &str, blocked: bool) -> Value {
    let redacted = format!("[{}_REDACTED]", config.category);
    let mode = detect_mode_for(blocked);
    json!({
        "type": "data_masking_leak",
        "severity": config.severity,
        "source": "asg-data-masking",
        "score": config.score(),
        "detail": "sensitive data detection by asg-data-masking",
        "direction": direction,
        "hit_content": redacted,
        "rule_name": "asg-data-masking",
        "rule_group": config.category,
        "match_method": "keyword",
        "matched_text": redacted,
        "reason": format!("命中敏感词规则[{}]，匹配方式=keyword，命中片段={}；处理动作={}", config.category, redacted, mode),
        "detect_mode": mode,
        "blocked": blocked,
        "timestamp_ms": now_ms(),
    })
}

pub fn emit_event(config: &AsgEnhanceConfig, direction: &str, blocked: bool) {
    let mut map = read_ai_log();
    let events = map
        .as_object_mut()
        .and_then(|object| object.get_mut(EVENT_KEY))
        .and_then(Value::as_array_mut);
    let mut event = build_event(config, direction, blocked);
    // 拦截在 filter #4 本地拒绝，ai-agent-guard 未执行，采集器只能走 access log raw
    // 降级路径；access log 格式不含 x-agent-session-id，须由插件把它带进 ai_log，
    // 否则记录级 session_id 会被硬编码为 degraded_YYYYMMDD_HH。
    if let Some(object) = event.as_object_mut() {
        object.insert("session_id".to_string(), json!(request_header("x-agent-session-id")));
    }
    match events {
        Some(list) => list.push(event.clone()),
        None => {
            if let Some(object) = map.as_object_mut() {
                object.insert(EVENT_KEY.to_string(), json!([event]));
            }
        }
    }
    write_ai_log(&map);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_action_is_alert() {
        let config = AsgEnhanceConfig::default();
        assert_eq!(config.action, "alert");
        assert!(config.is_alert());
        assert!(!config.is_block());
    }

    #[test]
    fn only_block_is_a_deny_action() {
        let mut config = AsgEnhanceConfig::default();
        for action in ["alert", "mask", "", "unknown"] {
            config.action = action.to_string();
            assert!(config.is_alert(), "action={} should alert", action);
            assert!(!config.is_block(), "action={} should not block", action);
        }
        config.action = "block".to_string();
        assert!(config.is_block());
        assert!(!config.is_alert());
    }

    #[test]
    fn event_has_all_detail_fields_with_placeholder() {
        let config = AsgEnhanceConfig::default();
        let alert = build_event(&config, "request", false);
        assert_eq!(alert["hit_content"], "[secret_REDACTED]");
        assert_eq!(alert["matched_text"], "[secret_REDACTED]");
        assert_eq!(alert["detect_mode"], "alert");
        assert_eq!(alert["match_method"], "keyword");
        assert_eq!(alert["rule_name"], "asg-data-masking");
        let reason = alert["reason"].as_str().unwrap();
        assert!(reason.contains("处理动作=alert"), "reason={}", reason);
        assert!(reason.contains("[secret_REDACTED]"), "reason={}", reason);

        let blocked = build_event(&config, "response", true);
        assert_eq!(blocked["detect_mode"], "block");
        assert_eq!(blocked["direction"], "response");
        assert!(blocked["reason"].as_str().unwrap().contains("处理动作=block"));
    }

    #[test]
    fn event_never_leaks_raw_sensitive_text() {
        // 事件构造只接收 config/direction/blocked，没有任何输入正文参数，
        // 从接口层面保证不可能把原始敏感数据写进 ai_log / 审计库。
        let mut config = AsgEnhanceConfig::default();
        config.category = "phone_cn".to_string();
        let event = build_event(&config, "request", true).to_string();
        assert!(event.contains("[phone_cn_REDACTED]"));
        assert!(!event.contains("13800138000"), "event={}", event);
    }
}
