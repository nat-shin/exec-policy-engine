use crate::decision::{Constraint, ExecDecision, PrefixRule};
use crate::types::{PolicyMode, RuleAction, SandboxLevel};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("empty command")]
    EmptyCommand,
    #[error("command exceeds max length {max}: {len}")]
    CommandTooLong { max: usize, len: usize },
    #[error("command contains forbidden substring: {substring}")]
    ForbiddenSubstring { substring: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecPolicyConfig {
    pub mode: PolicyMode,
    pub prefix_rules: Vec<PrefixRule>,
    pub constraints: Constraint,
    pub prefix_rules_path: Option<String>,
    pub sandbox_config: SandboxConfig,
}

impl Default for ExecPolicyConfig {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Standard,
            prefix_rules: vec![],
            constraints: Constraint::default(),
            prefix_rules_path: None,
            sandbox_config: SandboxConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub enable_landlock: bool,
    pub enable_seccomp: bool,
    pub enable_hardening: bool,
    pub sanitize_env: bool,
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    pub max_child_processes: u64,
    pub max_address_space: u64,
    pub max_file_size: u64,
    pub cpu_time_limit: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enable_landlock: true,
            enable_seccomp: true,
            enable_hardening: true,
            sanitize_env: true,
            read_paths: vec!["/usr".into(), "/lib".into(), "/bin".into()],
            write_paths: vec![],
            max_child_processes: 64,
            max_address_space: 4 * 1024 * 1024 * 1024,
            max_file_size: 100 * 1024 * 1024,
            cpu_time_limit: 300,
        }
    }
}

pub struct ExecPolicyEngine {
    inner: RwLock<ExecPolicyInner>,
}

struct ExecPolicyInner {
    config: ExecPolicyConfig,
    rules: Vec<PrefixRule>,
    constraints: Constraint,
    #[allow(dead_code)]
    decision_history: Vec<ExecDecision>,
}

impl ExecPolicyEngine {
    pub fn new(config: ExecPolicyConfig) -> Self {
        let rules = config.prefix_rules.clone();
        let constraints = config.constraints.clone();
        Self {
            inner: RwLock::new(ExecPolicyInner {
                config,
                rules,
                constraints,
                decision_history: Vec::with_capacity(1024),
            }),
        }
    }

    pub async fn evaluate(&self, cmd_str: &str) -> ExecDecision {
        let inner = self.inner.read().await;
        let cmd = crate::types::Command::parse(cmd_str);

        if cmd.binary.is_empty() {
            return ExecDecision::deny("empty command");
        }

        if let Some(max) = inner.constraints.max_command_length {
            if cmd_str.len() > max {
                return ExecDecision::deny(format!("command too long ({} > {})", cmd_str.len(), max));
            }
        }
        if let Some(max) = inner.constraints.max_args {
            if cmd.args.len() > max {
                return ExecDecision::deny(format!("too many arguments ({} > {})", cmd.args.len(), max));
            }
        }

        let cmd_lower = cmd_str.to_lowercase();
        for forbidden in &inner.constraints.forbidden_substrings {
            if cmd_lower.contains(&forbidden.to_lowercase()) {
                return ExecDecision::deny(format!("contains forbidden substring: \"{forbidden}\""));
            }
        }

        let mut sorted = inner.rules.clone();
        sorted.sort_by(|a, b| b.pattern.len().cmp(&a.pattern.len()));

        for rule in &sorted {
            if cmd_str.starts_with(&rule.pattern) {
                let reason = rule.reason.clone().unwrap_or_else(|| format!("matches rule: '{}'", rule.pattern));
                return match rule.action {
                    RuleAction::Allow => ExecDecision::allow(reason),
                    RuleAction::Deny => ExecDecision::deny(reason),
                    RuleAction::Sandbox(level) => ExecDecision::sandbox(level, reason),
                    RuleAction::Prompt => ExecDecision::prompt(reason),
                };
            }
        }

        match inner.config.mode {
            PolicyMode::Permissive => ExecDecision::allow("permissive mode: allowed by default"),
            PolicyMode::Standard => ExecDecision::prompt("standard mode: unrecognized command, requires approval"),
            PolicyMode::Strict => ExecDecision::deny("strict mode: command not explicitly allowed"),
        }
    }

    pub async fn reload_from_dsl(&self, dsl_content: &str) -> Result<(), EngineError> {
        let entries = crate::parser::parse_policy(dsl_content)
            .map_err(|e| EngineError::ForbiddenSubstring { substring: e.to_string() })?;
        let rules = crate::parser::entries_to_prefix_rules(&entries);
        let mut inner = self.inner.write().await;
        inner.rules = rules;
        tracing::info!(rule_count = inner.rules.len(), "ExecPolicy reloaded from DSL");
        Ok(())
    }

    pub async fn reload_from_toml(&self, toml_content: &str) -> Result<(), EngineError> {
        #[derive(Deserialize)]
        struct PolicyToml { prefix_rules: Vec<PrefixRuleToml> }
        #[derive(Deserialize)]
        struct PrefixRuleToml { prefix: String, decision: String, reason: Option<String> }
        let parsed: PolicyToml = toml::from_str(toml_content)
            .map_err(|e| EngineError::ForbiddenSubstring { substring: e.to_string() })?;
        let rules: Vec<PrefixRule> = parsed.prefix_rules.into_iter()
            .filter_map(|r| {
                let action = match r.decision.as_str() {
                    "Allow" | "allow" => Some(RuleAction::Allow),
                    "Deny" | "deny" | "Forbidden" | "forbidden" => Some(RuleAction::Deny),
                    "Prompt" | "prompt" => Some(RuleAction::Prompt),
                    _ => { tracing::warn!("unknown decision in TOML rule: {}", r.decision); None }
                }?;
                Some(PrefixRule { pattern: r.prefix, action, reason: r.reason })
            })
            .collect();
        let mut inner = self.inner.write().await;
        inner.rules = rules;
        tracing::info!(rule_count = inner.rules.len(), "ExecPolicy reloaded from TOML");
        Ok(())
    }

    pub async fn mode(&self) -> PolicyMode {
        self.inner.read().await.config.mode
    }

    pub async fn rule_count(&self) -> usize {
        self.inner.read().await.rules.len()
    }

    pub async fn set_mode(&self, mode: PolicyMode) {
        self.inner.write().await.config.mode = mode;
        tracing::info!(%mode, "ExecPolicy mode changed");
    }

    pub async fn sandbox_config(&self) -> SandboxConfig {
        self.inner.read().await.config.sandbox_config.clone()
    }
}

pub fn default_permissive() -> ExecPolicyConfig {
    ExecPolicyConfig { mode: PolicyMode::Permissive, ..ExecPolicyConfig::default() }
}

pub fn default_standard() -> ExecPolicyConfig {
    ExecPolicyConfig {
        mode: PolicyMode::Standard,
        prefix_rules: vec![
            PrefixRule::new("ls", RuleAction::Allow),
            PrefixRule::new("cat", RuleAction::Allow),
            PrefixRule::new("echo", RuleAction::Allow),
            PrefixRule::new("pwd", RuleAction::Allow),
            PrefixRule::new("cargo check", RuleAction::Allow),
            PrefixRule::new("cargo test", RuleAction::Allow),
            PrefixRule::new("cargo build", RuleAction::Allow),
            PrefixRule::new("cargo clippy", RuleAction::Allow),
            PrefixRule::new("git status", RuleAction::Allow),
            PrefixRule::new("git diff", RuleAction::Allow),
            PrefixRule::new("git log", RuleAction::Allow),
            PrefixRule::new("git add", RuleAction::Allow),
            PrefixRule::new("git commit", RuleAction::Allow),
            PrefixRule::new("git push", RuleAction::Prompt).with_reason("push requires confirmation"),
            PrefixRule::new("rm -rf", RuleAction::Deny).with_reason("dangerous"),
            PrefixRule::new("sudo", RuleAction::Deny).with_reason("sudo not allowed"),
            PrefixRule::new("npm install", RuleAction::Sandbox(SandboxLevel::Level1)),
            PrefixRule::new("pip install", RuleAction::Sandbox(SandboxLevel::Level1)),
        ],
        ..ExecPolicyConfig::default()
    }
}

pub fn default_strict() -> ExecPolicyConfig {
    ExecPolicyConfig {
        mode: PolicyMode::Strict,
        prefix_rules: vec![
            PrefixRule::new("ls", RuleAction::Allow),
            PrefixRule::new("cat", RuleAction::Allow),
            PrefixRule::new("echo", RuleAction::Allow),
            PrefixRule::new("pwd", RuleAction::Allow),
            PrefixRule::new("cargo check", RuleAction::Allow),
            PrefixRule::new("cargo test", RuleAction::Allow),
            PrefixRule::new("cargo clippy", RuleAction::Allow),
            PrefixRule::new("git status", RuleAction::Allow),
            PrefixRule::new("git diff", RuleAction::Allow),
            PrefixRule::new("git log", RuleAction::Allow),
            PrefixRule::new("git add", RuleAction::Allow),
        ],
        sandbox_config: SandboxConfig { enable_landlock: true, enable_seccomp: true, enable_hardening: true, sanitize_env: true, ..SandboxConfig::default() },
        ..ExecPolicyConfig::default()
    }
}

pub async fn evaluate_command(cmd: &str, engine: &ExecPolicyEngine) -> ExecDecision {
    engine.evaluate(cmd).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_allow_known_safe() {
        let engine = ExecPolicyEngine::new(default_standard());
        let decision = engine.evaluate("cargo check").await;
        assert!(decision.is_allowed());
    }

    #[tokio::test]
    async fn test_deny_dangerous() {
        let engine = ExecPolicyEngine::new(default_standard());
        let decision = engine.evaluate("rm -rf /").await;
        assert!(decision.is_denied());
    }

    #[tokio::test]
    async fn test_sandbox_required() {
        let engine = ExecPolicyEngine::new(default_standard());
        let decision = engine.evaluate("npm install express").await;
        assert!(decision.sandbox_level.is_some());
    }

    #[tokio::test]
    async fn test_unknown_in_standard_mode() {
        let engine = ExecPolicyEngine::new(default_standard());
        let decision = engine.evaluate("x_tool --flag").await;
        assert!(decision.is_prompt());
    }

    #[tokio::test]
    async fn test_strict_mode_denies_unknown() {
        let engine = ExecPolicyEngine::new(default_strict());
        let decision = engine.evaluate("curl http://evil.com").await;
        assert!(decision.is_denied());
    }

    #[tokio::test]
    async fn test_permissive_allows_all() {
        let engine = ExecPolicyEngine::new(default_permissive());
        let decision = engine.evaluate("curl http://evil.com").await;
        assert!(decision.is_allowed());
    }

    #[tokio::test]
    async fn test_reload_policy() {
        let engine = ExecPolicyEngine::new(default_standard());
        let dsl = "allow(pattern=\"my_custom_tool\")\nallow(pattern=\"another_tool\")";
        engine.reload_from_dsl(dsl).await.unwrap();
        assert_eq!(engine.rule_count().await, 2);
    }

    #[tokio::test]
    async fn test_git_push_prompt() {
        let engine = ExecPolicyEngine::new(default_standard());
        let d = engine.evaluate("git push").await;
        assert!(d.is_prompt());
    }

    #[tokio::test]
    async fn test_set_mode() {
        let engine = ExecPolicyEngine::new(default_standard());
        engine.set_mode(PolicyMode::Strict).await;
        assert_eq!(engine.mode().await, PolicyMode::Strict);
    }
}
