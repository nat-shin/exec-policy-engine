use crate::decision::PrefixRule;
use crate::types::{RuleAction, SandboxLevel};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("syntax error on line {line}: {message}")]
    Syntax { line: usize, message: String },
    #[error("unknown action: {0}")]
    UnknownAction(String),
    #[error("missing required parameter: {0}")]
    MissingParam(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleEntry {
    pub line: usize,
    pub action: String,
    pub params: HashMap<String, RuleValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleValue {
    String(String),
    Int(i64),
    Bool(bool),
    Array(Vec<RuleValue>),
}

impl RuleValue {
    pub fn as_string(&self) -> Option<&str> {
        match self {
            RuleValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            RuleValue::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            RuleValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_strings(&self) -> Option<Vec<&str>> {
        match self {
            RuleValue::Array(arr) => {
                let mut result = Vec::new();
                for v in arr {
                    match v {
                        RuleValue::String(s) => result.push(s.as_str()),
                        _ => return None,
                    }
                }
                Some(result)
            }
            RuleValue::String(s) => Some(vec![s.as_str()]),
            _ => None,
        }
    }
}

pub fn parse_policy(input: &str) -> Result<Vec<RuleEntry>, ParseError> {
    let mut entries = Vec::new();
    for (line_num, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let entry = parse_rule_entry(trimmed, line_num + 1)?;
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_rule_entry(line: &str, line_num: usize) -> Result<RuleEntry, ParseError> {
    let paren_open = line.find('(').ok_or_else(|| ParseError::Syntax {
        line: line_num,
        message: "expected '(' after rule name".to_string(),
    })?;
    let paren_close = line.rfind(')').ok_or_else(|| ParseError::Syntax {
        line: line_num,
        message: "expected ')' to close rule".to_string(),
    })?;

    let action = line[..paren_open].trim().to_string();
    let params_str = &line[paren_open + 1..paren_close];

    match action.as_str() {
        "allow" | "deny" | "prompt" | "sandbox" => {}
        _ => return Err(ParseError::UnknownAction(action)),
    }

    let params = parse_params(params_str, line_num)?;
    Ok(RuleEntry { line: line_num, action, params })
}

fn parse_params(input: &str, line_num: usize) -> Result<HashMap<String, RuleValue>, ParseError> {
    let mut params = HashMap::new();
    let remaining = input.trim();
    if remaining.is_empty() {
        return Ok(params);
    }

    let mut i = 0;
    let chars: Vec<char> = remaining.chars().collect();
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() { i += 1; }
        if i >= chars.len() { break; }

        let key_start = i;
        while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') { i += 1; }
        let key: String = chars[key_start..i].iter().collect();
        if key.is_empty() {
            return Err(ParseError::Syntax { line: line_num, message: "expected parameter name".into() });
        }

        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == '=') { i += 1; }

        let value = parse_value(&chars, &mut i, line_num, &key)?;
        params.insert(key, value);

        while i < chars.len() && (chars[i] == ',' || chars[i].is_whitespace()) { i += 1; }
    }
    Ok(params)
}

fn parse_value(chars: &[char], i: &mut usize, line: usize, param: &str) -> Result<RuleValue, ParseError> {
    if *i >= chars.len() {
        return Err(ParseError::Syntax { line, message: format!("expected value for {param}") });
    }
    match chars[*i] {
        '"' => {
            *i += 1;
            let start = *i;
            while *i < chars.len() && chars[*i] != '"' { *i += 1; }
            if *i >= chars.len() {
                return Err(ParseError::Syntax { line, message: "unterminated string".into() });
            }
            let s: String = chars[start..*i].iter().collect();
            *i += 1;
            Ok(RuleValue::String(s))
        }
        't' | 'f' => {
            let rest: String = chars[*i..].iter().collect();
            if rest.starts_with("true") { *i += 4; Ok(RuleValue::Bool(true)) }
            else if rest.starts_with("false") { *i += 5; Ok(RuleValue::Bool(false)) }
            else {
                Err(ParseError::Syntax { line, message: format!("invalid boolean near '{}'", &rest[..rest.len().min(10)]) })
            }
        }
        '[' => {
            *i += 1;
            let mut arr = Vec::new();
            while *i < chars.len() && chars[*i] != ']' {
                while *i < chars.len() && (chars[*i].is_whitespace() || chars[*i] == ',') { *i += 1; }
                if *i < chars.len() && chars[*i] == ']' { break; }
                let val = parse_value(chars, i, line, param)?;
                arr.push(val);
            }
            if *i >= chars.len() {
                return Err(ParseError::Syntax { line, message: "unterminated array".into() });
            }
            *i += 1;
            Ok(RuleValue::Array(arr))
        }
        '0'..='9' | '-' => {
            let start = *i;
            while *i < chars.len() && (chars[*i].is_ascii_digit() || chars[*i] == '-') { *i += 1; }
            let num_str: String = chars[start..*i].iter().collect();
            let num = num_str.parse::<i64>().map_err(|_| {
                ParseError::Syntax { line, message: format!("invalid number: {num_str}") }
            })?;
            Ok(RuleValue::Int(num))
        }
        c => Err(ParseError::Syntax { line, message: format!("unexpected character: '{c}'") }),
    }
}

pub fn entries_to_prefix_rules(entries: &[RuleEntry]) -> Vec<PrefixRule> {
    let mut rules: Vec<PrefixRule> = Vec::new();
    for entry in entries {
        if let Some(action) = resolve_action(&entry.action, entry) {
            let pattern = entry.params.get("pattern")
                .and_then(|v| v.as_string())
                .map(|s| s.to_string())
                .unwrap_or_default();
            let reason = entry.params.get("reason")
                .and_then(|v| v.as_string())
                .map(|s| s.to_string());
            rules.push(PrefixRule { pattern, action, reason });
        }
    }
    rules
}

fn resolve_action(action_name: &str, entry: &RuleEntry) -> Option<RuleAction> {
    match action_name {
        "allow" => Some(RuleAction::Allow),
        "deny" => Some(RuleAction::Deny),
        "prompt" => Some(RuleAction::Prompt),
        "sandbox" => {
            let level = entry.params.get("level")
                .and_then(|v| v.as_string())
                .unwrap_or("level1");
            match level {
                "level1" => Some(RuleAction::Sandbox(SandboxLevel::Level1)),
                "level2" => Some(RuleAction::Sandbox(SandboxLevel::Level2)),
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn serialize_policy(rules: &[PrefixRule]) -> String {
    let mut output = String::new();
    output.push_str("# ExecPolicy — Starlark DSL\n");
    output.push_str("# Auto-generated\n\n");
    for rule in rules {
        let action_str = match rule.action {
            RuleAction::Allow => "allow",
            RuleAction::Deny => "deny",
            RuleAction::Prompt => "prompt",
            RuleAction::Sandbox(_) => "sandbox",
        };
        let extra = match rule.action {
            RuleAction::Sandbox(SandboxLevel::Level2) => ", level=\"level2\"".to_string(),
            _ => String::new(),
        };
        let reason = rule.reason.as_ref().map(|r| format!(", reason=\"{}\"", r)).unwrap_or_default();
        let line = format!("{}(pattern=\"{}\"{}{})\n", action_str, rule.pattern, extra, reason);
        output.push_str(&line);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> &'static str {
        r#"
allow(pattern="cargo check")
allow(pattern="cargo test")
allow(pattern="ls")
allow(pattern="echo")
deny(pattern="rm -rf", reason="dangerous: irreversible deletion")
deny(pattern="dd if=", reason="dangerous: direct device write")
denyd(pattern="mkfs.")
prompt(pattern="git push", reason="push requires confirmation")
sandbox(pattern="npm install")
sandbox(pattern="pip install", level="level1")
"#.trim()
    }

    #[test]
    fn test_parse_empty_policy() {
        let entries = parse_policy("").unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn test_parse_single_rule() {
        let entries = parse_policy("allow(pattern=\"cargo check\")").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].action, "allow");
    }

    #[test]
    fn test_serialize_roundtrip() {
        let input = sample_policy();
        let entries = parse_policy(input).unwrap();
        let rules = entries_to_prefix_rules(&entries);
        let serialized = serialize_policy(&rules);
        let re_entries = parse_policy(&serialized).unwrap();
        assert_eq!(entries.len(), re_entries.len());
    }

    #[test]
    fn test_parse_invalid_action() {
        let result = parse_policy("unknown(pattern=\"test\")");
        assert!(result.is_err());
        match result {
            Err(ParseError::UnknownAction(a)) => assert_eq!(a, "unknown"),
            _ => panic!("expected UnknownAction"),
        }
    }

    #[test]
    fn test_entries_to_rules() {
        let entries = parse_policy(sample_policy()).unwrap();
        let rules = entries_to_prefix_rules(&entries);
        assert!(rules.iter().any(|r| r.pattern == "cargo check"));
    }
}
