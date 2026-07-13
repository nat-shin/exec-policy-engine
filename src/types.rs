use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxLevel {
    None,
    Level1,
    Level2,
}

impl SandboxLevel {
    pub fn requires_landlock(self) -> bool {
        matches!(self, SandboxLevel::Level1)
    }
    pub fn requires_seccomp(self) -> bool {
        matches!(self, SandboxLevel::Level1 | SandboxLevel::Level2)
    }
    pub fn requires_hardening(self) -> bool {
        matches!(self, SandboxLevel::Level1 | SandboxLevel::Level2)
    }
    pub fn requires_network_isolation(self) -> bool {
        matches!(self, SandboxLevel::Level1)
    }
}

impl fmt::Display for SandboxLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SandboxLevel::None => write!(f, "none"),
            SandboxLevel::Level1 => write!(f, "level1"),
            SandboxLevel::Level2 => write!(f, "level2"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Permissive,
    Standard,
    Strict,
}

impl PolicyMode {
    pub fn default_sandbox_level(self) -> SandboxLevel {
        match self {
            PolicyMode::Permissive => SandboxLevel::None,
            PolicyMode::Standard | PolicyMode::Strict => SandboxLevel::Level1,
        }
    }
    pub fn requires_sandbox(self) -> bool {
        matches!(self, PolicyMode::Standard | PolicyMode::Strict)
    }
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyMode::Permissive => write!(f, "permissive"),
            PolicyMode::Standard => write!(f, "standard"),
            PolicyMode::Strict => write!(f, "strict"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExecDecisionId(u64);

impl ExecDecisionId {
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for ExecDecisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exec-{:016x}", self.0)
    }
}

impl Default for ExecDecisionId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    Deny,
    Sandbox(SandboxLevel),
    Prompt,
}

impl fmt::Display for RuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleAction::Allow => write!(f, "allow"),
            RuleAction::Deny => write!(f, "deny"),
            RuleAction::Sandbox(lvl) => write!(f, "sandbox({})", lvl),
            RuleAction::Prompt => write!(f, "prompt"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub raw: String,
    pub binary: String,
    pub args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub inner_command: Option<Box<Command>>,
}

impl Command {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        let mut env_vars: Vec<(String, String)> = Vec::new();
        let mut cmd_start = 0;
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for (i, token) in tokens.iter().enumerate() {
            if let Some(pos) = token.find('=') {
                if pos > 0 {
                    let key = token[..pos].to_string();
                    if key.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                        let val = token[pos + 1..].trim_matches('"').trim_matches('\'').to_string();
                        env_vars.push((key, val));
                        cmd_start = i + 1;
                        continue;
                    }
                }
            }
            break;
        }
        let remaining = tokens[cmd_start..].join(" ");
        let inner = Self::unwrap_shell_wrapper(&remaining);
        let (inner_binary, inner_args) = if let Some(ref inner_cmd) = inner {
            let binary = inner_cmd.split_whitespace().next().unwrap_or("").to_string();
            let args: Vec<String> = inner_cmd.split_whitespace().skip(1).map(String::from).collect();
            (binary, args)
        } else {
            let binary = tokens.get(cmd_start).map(|s| s.to_string()).unwrap_or_default();
            let args: Vec<String> = tokens[cmd_start + 1..].iter().map(|s| s.to_string()).collect();
            (binary, args)
        };
        Self {
            raw: raw.to_string(),
            binary: inner_binary,
            args: inner_args,
            env_vars,
            inner_command: inner.map(|c| Box::new(Command {
                raw: c,
                binary: String::new(),
                args: vec![],
                env_vars: vec![],
                inner_command: None,
            })),
        }
    }

    fn unwrap_shell_wrapper(cmd: &str) -> Option<String> {
        let trimmed = cmd.trim();
        for wrapper in &["/bin/sh -c ", "/bin/bash -c ", "sh -c ", "bash -c ", "zsh -c "] {
            if let Some(inner) = trimmed.strip_prefix(wrapper) {
                let inner = inner.trim().trim_matches('"').trim_matches('\'');
                return Some(inner.to_string());
            }
        }
        None
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.binary, self.args.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_level_ordering() {
        assert!(SandboxLevel::Level1 > SandboxLevel::None);
        assert!(SandboxLevel::Level2 > SandboxLevel::Level1);
    }

    #[test]
    fn test_policy_mode_enforcement() {
        assert!(PolicyMode::Strict.requires_sandbox());
        assert!(!PolicyMode::Permissive.requires_sandbox());
    }

    #[test]
    fn test_command_parse_simple() {
        let cmd = Command::parse("cargo check");
        assert_eq!(cmd.binary, "cargo");
        assert_eq!(cmd.args, vec!["check"]);
    }

    #[test]
    fn test_command_parse_with_env_vars() {
        let cmd = Command::parse("CARGO_TARGET_DIR=/tmp cargo check");
        assert_eq!(cmd.binary, "cargo");
        assert_eq!(cmd.env_vars.len(), 1);
        assert_eq!(cmd.env_vars[0], ("CARGO_TARGET_DIR".to_string(), "/tmp".to_string()));
    }

    #[test]
    fn test_command_parse_shell_wrapper() {
        let cmd = Command::parse("/bin/sh -c \"cargo check\"");
        assert!(cmd.inner_command.is_some());
    }

    #[test]
    fn test_decision_id_monotonic() {
        let id1 = ExecDecisionId::new();
        let id2 = ExecDecisionId::new();
        assert!(id2.0 > id1.0);
    }
}
