//! Configuration loader and validator for `policy.toml` (and JSON parity for Tauri IPC).

use std::fs;
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_MAX_GIT_BODY_BYTES: usize = 52_428_800; // 50 MiB
pub const DEFAULT_MAX_GIT_PKTLINE_HEADER_BYTES: usize = 65_536; // 64 KiB
pub const DEFAULT_MAX_GIT_REF_UPDATES: usize = 1000;
pub const DEFAULT_APPROVAL_TTL_SECONDS: u64 = 300;
pub const DEFAULT_PROGRESS_INTERVAL_SECONDS: u64 = 5;

pub const KNOWN_MCP_TOOLS: &[&str] = &["read_repo", "create_branch", "open_pr", "merge_pr"];
pub const KNOWN_AGENT_TYPES: &[&str] = &["codex", "claude-code", "antigravity"];

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub version: u32,
    pub server: ServerConfig,
    pub github: GitHubConfig,
    pub git_policy: GitPolicyConfig,
    pub mcp_policy: McpPolicyConfig,
    pub approval: ApprovalConfig,
    pub agents: AgentsConfig,
    pub storage: StorageConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub port: u16,
    #[serde(default = "default_max_git_body_bytes")]
    pub max_git_body_bytes: usize,
    #[serde(default = "default_max_git_pktline_header_bytes")]
    pub max_git_pktline_header_bytes: usize,
    #[serde(default = "default_max_git_ref_updates")]
    pub max_git_ref_updates: usize,
    #[serde(default)]
    pub allow_non_loopback_bind: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubConfig {
    pub allowed_repo: String,
    pub api_base_url: String,
    pub git_base_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitPolicyConfig {
    pub allow_read: bool,
    pub protected_refs: Vec<String>,
    pub allowed_branch_prefixes: Vec<String>,
    pub allow_force_push: bool,
    pub allow_branch_delete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPolicyConfig {
    pub allowed_tools: Vec<String>,
    pub approval_required_tools: Vec<String>,
    pub allowed_pr_base_branches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalConfig {
    #[serde(default = "default_approval_ttl_seconds")]
    pub ttl_seconds: u64,
    #[serde(default = "default_progress_interval_seconds")]
    pub progress_interval_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentsConfig {
    pub allowed_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: String,
    pub secret_store_mode: SecretStoreMode,
    pub secret_file_dir: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretStoreMode {
    Keychain,
    File,
}

fn default_max_git_body_bytes() -> usize {
    DEFAULT_MAX_GIT_BODY_BYTES
}

fn default_max_git_pktline_header_bytes() -> usize {
    DEFAULT_MAX_GIT_PKTLINE_HEADER_BYTES
}

fn default_max_git_ref_updates() -> usize {
    DEFAULT_MAX_GIT_REF_UPDATES
}

fn default_approval_ttl_seconds() -> u64 {
    DEFAULT_APPROVAL_TTL_SECONDS
}

fn default_progress_interval_seconds() -> u64 {
    DEFAULT_PROGRESS_INTERVAL_SECONDS
}

/// Normalizes `<owner>/<repo>` to lowercase and rejects path traversal or malformed segments.
pub fn normalize_repo(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim().trim_end_matches(".git");
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() != 2 {
        return Err(ConfigError::Validation(format!(
            "repository must be in owner/repo format, got '{raw}'"
        )));
    }
    let mut normalized_parts = Vec::with_capacity(2);
    for part in parts {
        if part.is_empty() || part == "." || part == ".." {
            return Err(ConfigError::Validation(format!(
                "invalid repository segment '{part}' in '{raw}'"
            )));
        }
        let valid_chars = part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !valid_chars {
            return Err(ConfigError::Validation(format!(
                "repository segment '{part}' contains invalid characters"
            )));
        }
        normalized_parts.push(part.to_ascii_lowercase());
    }
    Ok(format!("{}/{}", normalized_parts[0], normalized_parts[1]))
}

impl PolicyConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(input)?;
        config.validate()?;
        config.github.allowed_repo = normalize_repo(&config.github.allowed_repo)?;
        Ok(config)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        let contents = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
            path: path_ref.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&contents)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::Validation(format!(
                "unsupported policy version {}, expected 1",
                self.version
            )));
        }

        let ip: IpAddr = self.server.bind_addr.parse().map_err(|_| {
            ConfigError::Validation(format!(
                "server.bind_addr '{}' is not a valid IP address",
                self.server.bind_addr
            ))
        })?;
        if !self.server.allow_non_loopback_bind && !ip.is_loopback() {
            return Err(ConfigError::Validation(format!(
                "server.bind_addr '{}' must be a loopback address",
                self.server.bind_addr
            )));
        }

        if self.server.max_git_body_bytes == 0 {
            return Err(ConfigError::Validation(
                "server.max_git_body_bytes must be greater than 0".into(),
            ));
        }
        if self.server.max_git_pktline_header_bytes == 0 {
            return Err(ConfigError::Validation(
                "server.max_git_pktline_header_bytes must be greater than 0".into(),
            ));
        }
        if self.server.max_git_ref_updates == 0 {
            return Err(ConfigError::Validation(
                "server.max_git_ref_updates must be greater than 0".into(),
            ));
        }

        let _ = normalize_repo(&self.github.allowed_repo)?;
        if self.github.api_base_url.trim().is_empty() {
            return Err(ConfigError::Validation(
                "github.api_base_url cannot be empty".into(),
            ));
        }
        if self.github.git_base_url.trim().is_empty() {
            return Err(ConfigError::Validation(
                "github.git_base_url cannot be empty".into(),
            ));
        }

        if self.approval.ttl_seconds == 0 {
            return Err(ConfigError::Validation(
                "approval.ttl_seconds must be greater than 0".into(),
            ));
        }
        if self.approval.progress_interval_seconds == 0 {
            return Err(ConfigError::Validation(
                "approval.progress_interval_seconds must be greater than 0".into(),
            ));
        }

        for tool in &self.mcp_policy.allowed_tools {
            if !KNOWN_MCP_TOOLS.contains(&tool.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "mcp_policy.allowed_tools contains unsupported tool '{tool}'"
                )));
            }
        }
        for tool in &self.mcp_policy.approval_required_tools {
            if !KNOWN_MCP_TOOLS.contains(&tool.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "mcp_policy.approval_required_tools contains unsupported tool '{tool}'"
                )));
            }
        }

        if self.agents.allowed_types.is_empty() {
            return Err(ConfigError::Validation(
                "agents.allowed_types cannot be empty".into(),
            ));
        }
        for agent in &self.agents.allowed_types {
            if !KNOWN_AGENT_TYPES.contains(&agent.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "agents.allowed_types contains unsupported agent type '{agent}'"
                )));
            }
        }

        if self.storage.sqlite_path.trim().is_empty() {
            return Err(ConfigError::Validation(
                "storage.sqlite_path cannot be empty".into(),
            ));
        }
        if self.storage.secret_file_dir.trim().is_empty() {
            return Err(ConfigError::Validation(
                "storage.secret_file_dir cannot be empty".into(),
            ));
        }

        Ok(())
    }

    /// Returns `(owner, repo_name)` split from normalized `github.allowed_repo`.
    pub fn allowed_owner_and_repo(&self) -> Result<(String, String), ConfigError> {
        let normalized = normalize_repo(&self.github.allowed_repo)?;
        let (owner, repo) = normalized
            .split_once('/')
            .ok_or_else(|| ConfigError::Validation("invalid allowed_repo".into()))?;
        Ok((owner.to_string(), repo.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_policy_example_toml_with_required_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policy.example.toml");
        let cfg = PolicyConfig::from_file(path).expect("policy.example.toml must parse cleanly");
        assert_eq!(cfg.approval.ttl_seconds, 300);
        assert_eq!(cfg.server.max_git_body_bytes, 52_428_800);
        assert_eq!(cfg.server.max_git_pktline_header_bytes, 65_536);
        assert_eq!(cfg.server.max_git_ref_updates, 1000);
        assert_eq!(cfg.github.allowed_repo, "octo-org/grantgate-sandbox");
    }

    #[test]
    fn rejects_non_loopback_bind_and_bad_repo() {
        let bad = include_str!("../../../policy.example.toml").replace("127.0.0.1", "0.0.0.0");
        assert!(PolicyConfig::from_toml_str(&bad).is_err());
        assert!(normalize_repo("../etc/passwd").is_err());
        assert!(normalize_repo("only-one-segment").is_err());
        assert_eq!(
            normalize_repo("Octo-Org/MyRepo.git").unwrap(),
            "octo-org/myrepo"
        );
    }
}
