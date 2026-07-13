use crate::engine::{ExecPolicyConfig, SandboxConfig};
use crate::types::PolicyMode;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecPolicyConfigToml {
    #[serde(default = "default_policy_mode")]
    pub mode: String,
    #[serde(default = "default_policy_path")]
    pub rules_path: String,
    #[serde(default = "default_enable_landlock")]
    pub enable_landlock: bool,
    #[serde(default = "default_enable_seccomp")]
    pub enable_seccomp: bool,
    #[serde(default = "default_enable_hardening")]
    pub enable_hardening: bool,
    #[serde(default = "default_sanitize_env")]
    pub sanitize_env: bool,
    #[serde(default)]
    pub extra_env_vars: Vec<String>,
    #[serde(default)]
    pub read_paths: Vec<String>,
    #[serde(default)]
    pub write_paths: Vec<String>,
}

fn default_policy_mode() -> String { "standard".to_string() }
fn default_policy_path() -> String { "governance/exec_policy.star".to_string() }
fn default_enable_landlock() -> bool { true }
fn default_enable_seccomp() -> bool { true }
fn default_enable_hardening() -> bool { true }
fn default_sanitize_env() -> bool { true }

impl Default for ExecPolicyConfigToml {
    fn default() -> Self {
        Self {
            mode: default_policy_mode(),
            rules_path: default_policy_path(),
            enable_landlock: default_enable_landlock(),
            enable_seccomp: default_enable_seccomp(),
            enable_hardening: default_enable_hardening(),
            sanitize_env: default_sanitize_env(),
            extra_env_vars: vec![],
            read_paths: vec![],
            write_paths: vec![],
        }
    }
}

impl ExecPolicyConfigToml {
    pub fn to_engine_config(&self) -> ExecPolicyConfig {
        let mode = match self.mode.as_str() {
            "permissive" => PolicyMode::Permissive,
            "strict" => PolicyMode::Strict,
            _ => PolicyMode::Standard,
        };
        ExecPolicyConfig {
            mode,
            sandbox_config: SandboxConfig {
                enable_landlock: self.enable_landlock,
                enable_seccomp: self.enable_seccomp,
                enable_hardening: self.enable_hardening,
                sanitize_env: self.sanitize_env,
                read_paths: self.read_paths.clone(),
                write_paths: self.write_paths.clone(),
                ..SandboxConfig::default()
            },
            prefix_rules_path: Some(self.rules_path.clone()),
            ..ExecPolicyConfig::default()
        }
    }

    pub fn load(path: &Path) -> ExecPolicyConfig {
        let full_path = path.parent().map(|p| p.join("governance.toml")).unwrap_or_default();
        match std::fs::read_to_string(&full_path) {
            Ok(content) => {
                #[derive(Deserialize)]
                struct Root { #[serde(default)] exec_policy: ExecPolicyConfigToml }
                match toml::from_str::<Root>(&content) {
                    Ok(root) => {
                        let cfg = root.exec_policy.to_engine_config();
                        tracing::info!(path = %full_path.display(), mode = %cfg.mode, "Governance exec-policy loaded");
                        cfg
                    }
                    Err(e) => {
                        tracing::warn!("Failed to parse governance.toml exec-policy: {e}; using defaults");
                        ExecPolicyConfig::default()
                    }
                }
            }
            Err(_) => {
                tracing::debug!("No governance.toml found at {:?}; using default exec-policy", full_path);
                ExecPolicyConfig::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_toml_config() {
        let toml_cfg = ExecPolicyConfigToml::default();
        assert_eq!(toml_cfg.mode, "standard");
        assert!(toml_cfg.enable_landlock);
    }

    #[test]
    fn test_toml_to_engine_config_standard() {
        let toml_cfg = ExecPolicyConfigToml::default();
        let engine_cfg = toml_cfg.to_engine_config();
        assert_eq!(engine_cfg.mode, PolicyMode::Standard);
        assert!(engine_cfg.sandbox_config.enable_landlock);
    }

    #[test]
    fn test_toml_to_engine_config_permissive() {
        let toml_cfg = ExecPolicyConfigToml { mode: "permissive".into(), ..Default::default() };
        let engine_cfg = toml_cfg.to_engine_config();
        assert_eq!(engine_cfg.mode, PolicyMode::Permissive);
    }

    #[test]
    fn test_load_nonexistent_path() {
        let p = Path::new("/tmp/__nonexistent_governance__");
        let cfg = ExecPolicyConfigToml::load(p);
        assert_eq!(cfg.mode, PolicyMode::Standard);
    }
}
