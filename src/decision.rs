use crate::types::{ExecDecisionId, RuleAction, SandboxLevel};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecDecision {
    pub id: ExecDecisionId,
    pub action: RuleAction,
    pub reason: String,
    pub timestamp_ns: u128,
    pub sandbox_level: Option<SandboxLevel>,
}

impl ExecDecision {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            id: ExecDecisionId::new(),
            action: RuleAction::Allow,
            reason: reason.into(),
            timestamp_ns: now_nanos(),
            sandbox_level: None,
        }
    }
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            id: ExecDecisionId::new(),
            action: RuleAction::Deny,
            reason: reason.into(),
            timestamp_ns: now_nanos(),
            sandbox_level: None,
        }
    }
    pub fn prompt(reason: impl Into<String>) -> Self {
        Self {
            id: ExecDecisionId::new(),
            action: RuleAction::Prompt,
            reason: reason.into(),
            timestamp_ns: now_nanos(),
            sandbox_level: None,
        }
    }
    pub fn sandbox(level: SandboxLevel, reason: impl Into<String>) -> Self {
        Self {
            id: ExecDecisionId::new(),
            action: RuleAction::Sandbox(level),
            reason: reason.into(),
            timestamp_ns: now_nanos(),
            sandbox_level: Some(level),
        }
    }
    pub fn is_allowed(&self) -> bool {
        matches!(self.action, RuleAction::Allow)
    }
    pub fn is_denied(&self) -> bool {
        matches!(self.action, RuleAction::Deny)
    }
    pub fn is_prompt(&self) -> bool {
        matches!(self.action, RuleAction::Prompt)
    }
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefixRule {
    pub pattern: String,
    pub action: RuleAction,
    pub reason: Option<String>,
}

impl PrefixRule {
    pub fn new(pattern: impl Into<String>, action: RuleAction) -> Self {
        Self { pattern: pattern.into(), action, reason: None }
    }
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
    pub fn matches(&self, cmd: &str) -> bool {
        cmd.starts_with(&self.pattern)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Constraint {
    pub max_command_length: Option<usize>,
    pub max_arg_length: Option<usize>,
    pub max_args: Option<usize>,
    pub forbidden_substrings: Vec<String>,
}

impl Default for Constraint {
    fn default() -> Self {
        Self {
            max_command_length: Some(4096),
            max_arg_length: Some(1024),
            max_args: Some(128),
            forbidden_substrings: vec![
                "rm -rf /".into(),
                "dd if=".into(),
                "mkfs.".into(),
                ":(){".into(),
                "chmod -R 777".into(),
                "> /dev/sda".into(),
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allow_decision() {
        let d = ExecDecision::allow("safe command");
        assert!(d.is_allowed());
        assert!(!d.is_denied());
    }

    #[test]
    fn test_deny_decision() {
        let d = ExecDecision::deny("dangerous command");
        assert!(d.is_denied());
    }

    #[test]
    fn test_prompt_decision() {
        let d = ExecDecision::prompt("needs approval");
        assert!(d.is_prompt());
    }

    #[test]
    fn test_prefix_rule_match() {
        let rule = PrefixRule::new("cargo check", RuleAction::Allow);
        assert!(rule.matches("cargo check"));
        assert!(rule.matches("cargo check --target wasm32"));
        assert!(!rule.matches("cargo build"));
    }

    #[test]
    fn test_constraint_defaults() {
        let c = Constraint::default();
        assert_eq!(c.max_args, Some(128));
        assert_eq!(c.max_command_length, Some(4096));
    }

    #[test]
    fn test_sandbox_decision() {
        let d = ExecDecision::sandbox(SandboxLevel::Level1, "needs isolation");
        assert!(d.sandbox_level.is_some());
        assert_eq!(d.sandbox_level.unwrap(), SandboxLevel::Level1);
    }
}
