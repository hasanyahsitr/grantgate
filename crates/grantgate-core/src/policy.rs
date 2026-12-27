//! Runtime policy engine for Git Smart HTTP and MCP operations.

use serde::{Deserialize, Serialize};

use crate::config::{normalize_repo, PolicyConfig, KNOWN_MCP_TOOLS};

pub const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdate {
    pub old_sha: String,
    pub new_sha: String,
    pub refname: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow {
        reason: &'static str,
    },
    RequireApproval {
        reason: &'static str,
    },
    Deny {
        reason: &'static str,
        detail: String,
    },
}

#[derive(Clone)]
pub struct PolicyEngine {
    allowed_repo: String,
    allow_read: bool,
    protected_refs: Vec<String>,
    allowed_branch_prefixes: Vec<String>,
    allow_branch_delete: bool,
    allowed_tools: Vec<String>,
    approval_required_tools: Vec<String>,
    allowed_pr_base_branches: Vec<String>,
}

impl PolicyEngine {
    pub fn from_config(cfg: &PolicyConfig) -> Self {
        Self {
            allowed_repo: cfg.github.allowed_repo.to_ascii_lowercase(),
            allow_read: cfg.git_policy.allow_read,
            protected_refs: cfg.git_policy.protected_refs.clone(),
            allowed_branch_prefixes: cfg.git_policy.allowed_branch_prefixes.clone(),
            allow_branch_delete: cfg.git_policy.allow_branch_delete,
            allowed_tools: cfg.mcp_policy.allowed_tools.clone(),
            approval_required_tools: cfg.mcp_policy.approval_required_tools.clone(),
            allowed_pr_base_branches: cfg.mcp_policy.allowed_pr_base_branches.clone(),
        }
    }

    pub fn allowed_repo(&self) -> &str {
        &self.allowed_repo
    }

    pub fn is_allowed_pr_base(&self, base_branch: &str) -> bool {
        let trimmed = base_branch
            .strip_prefix("refs/heads/")
            .unwrap_or(base_branch);
        self.allowed_pr_base_branches.iter().any(|b| b == trimmed)
    }

    fn check_allowed_repo(&self, repo: &str) -> Result<String, PolicyDecision> {
        let normalized = normalize_repo(repo).map_err(|e| PolicyDecision::Deny {
            reason: "repo_not_allowed",
            detail: e.to_string(),
        })?;
        if normalized != self.allowed_repo {
            return Err(PolicyDecision::Deny {
                reason: "repo_not_allowed",
                detail: format!(
                    "repository '{normalized}' is not permitted (allowed: '{}')",
                    self.allowed_repo
                ),
            });
        }
        Ok(normalized)
    }

    fn is_valid_branch_name(branch: &str) -> bool {
        !(branch.is_empty()
            || branch.starts_with('/')
            || branch.ends_with('/')
            || branch.contains("..")
            || branch.contains('\\')
            || branch.contains("//")
            || branch.bytes().any(|b| b <= 0x20 || b == 0x7f))
    }

    fn matches_allowed_prefix(&self, full_ref: &str) -> bool {
        self.allowed_branch_prefixes.iter().any(|prefix| {
            full_ref
                .strip_prefix(prefix)
                .is_some_and(Self::is_valid_branch_name)
        })
    }

    pub fn evaluate_repo_read(&self, repo: &str) -> PolicyDecision {
        if let Err(deny) = self.check_allowed_repo(repo) {
            return deny;
        }
        if !self.allow_read {
            return PolicyDecision::Deny {
                reason: "read_not_allowed",
                detail: "repository reads are disabled by policy".into(),
            };
        }
        PolicyDecision::Allow {
            reason: "allowed_repo_read",
        }
    }

    /// Evaluates every ref update atomically; a single violation rejects the whole push.
    pub fn evaluate_git_receive_pack(&self, repo: &str, updates: &[RefUpdate]) -> PolicyDecision {
        if let Err(deny) = self.check_allowed_repo(repo) {
            return deny;
        }
        if updates.is_empty() {
            return PolicyDecision::Deny {
                reason: "empty_receive_pack",
                detail: "git-receive-pack contained no ref update commands".into(),
            };
        }
        for update in updates {
            let is_protected = self.protected_refs.iter().any(|p| p == &update.refname);
            let is_delete = update.new_sha == ZERO_SHA;
            if is_protected {
                if is_delete {
                    return PolicyDecision::Deny {
                        reason: "protected_ref_delete",
                        detail: format!("deleting protected ref '{}' is forbidden", update.refname),
                    };
                }
                return PolicyDecision::Deny {
                    reason: "protected_ref_push",
                    detail: format!(
                        "direct push to protected ref '{}' is forbidden",
                        update.refname
                    ),
                };
            }
            if is_delete && !self.allow_branch_delete {
                return PolicyDecision::Deny {
                    reason: "branch_delete_forbidden",
                    detail: format!("deleting ref '{}' is forbidden by policy", update.refname),
                };
            }
            if !self.matches_allowed_prefix(&update.refname) {
                return PolicyDecision::Deny {
                    reason: "ref_not_allowed",
                    detail: format!(
                        "ref '{}' is outside allowed branch prefixes",
                        update.refname
                    ),
                };
            }
        }
        PolicyDecision::Allow {
            reason: "feature_branch_allowed",
        }
    }

    pub fn evaluate_branch_create(&self, repo: &str, branch: &str) -> PolicyDecision {
        if let Err(deny) = self.check_allowed_repo(repo) {
            return deny;
        }
        let branch_name = branch.strip_prefix("refs/heads/").unwrap_or(branch);
        if !Self::is_valid_branch_name(branch_name) {
            return PolicyDecision::Deny {
                reason: "invalid_branch_name",
                detail: format!("branch '{branch}' is invalid"),
            };
        }
        let full_ref = format!("refs/heads/{branch_name}");
        if self.protected_refs.iter().any(|p| p == &full_ref) {
            return PolicyDecision::Deny {
                reason: "protected_ref_push",
                detail: format!("creating protected ref '{full_ref}' is forbidden"),
            };
        }
        if !self.matches_allowed_prefix(&full_ref) {
            return PolicyDecision::Deny {
                reason: "ref_not_allowed",
                detail: format!("ref '{full_ref}' is outside allowed branch prefixes"),
            };
        }
        PolicyDecision::Allow {
            reason: "feature_branch_allowed",
        }
    }

    pub fn evaluate_open_pr(&self, repo: &str, head: &str, base: &str) -> PolicyDecision {
        if let Err(deny) = self.check_allowed_repo(repo) {
            return deny;
        }
        let head_branch = head.strip_prefix("refs/heads/").unwrap_or(head);
        let head_ref = format!("refs/heads/{head_branch}");
        if self.protected_refs.iter().any(|p| p == &head_ref)
            || !self.matches_allowed_prefix(&head_ref)
        {
            return PolicyDecision::Deny {
                reason: "pr_head_not_allowed",
                detail: format!("PR head branch '{head_ref}' must match allowed branch prefixes"),
            };
        }
        if !self.is_allowed_pr_base(base) {
            return PolicyDecision::Deny {
                reason: "pr_base_not_allowed",
                detail: format!("PR base branch '{base}' is not allowed by policy"),
            };
        }
        PolicyDecision::Allow {
            reason: "open_pr_allowed",
        }
    }

    pub fn evaluate_mcp_tool(&self, tool_name: &str, repo: Option<&str>) -> PolicyDecision {
        if !KNOWN_MCP_TOOLS.contains(&tool_name)
            || !self.allowed_tools.iter().any(|t| t == tool_name)
        {
            return PolicyDecision::Deny {
                reason: "tool_or_admin_action_forbidden",
                detail: format!("tool '{tool_name}' is not permitted by GrantGate"),
            };
        }
        if let Some(r) = repo {
            if let Err(deny) = self.check_allowed_repo(r) {
                return deny;
            }
        }
        if self.approval_required_tools.iter().any(|t| t == tool_name) {
            return PolicyDecision::RequireApproval {
                reason: "human_approval_required",
            };
        }
        PolicyDecision::Allow {
            reason: "tool_allowed",
        }
    }
}
