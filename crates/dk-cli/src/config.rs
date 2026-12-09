//! Unified CLI launch configuration and Scope/PID bootstrap (`CON-01`, `MCP-05`, `OPEN-06`).

use std::path::{Path, PathBuf};

use dk_core::{
    AuthorId, BrandConfig, ChannelName, Clock, EnsureScopeRequest, Entropy, Kernel, KernelConfig,
    KernelError, RequestContext, ScopeChainRequest, ScopeId, SessionId, WorkspaceFs, WorkspaceRoot,
    current_parent_pid, read_pid_session_file, resolve_harness_pid_from, resolve_mem_home_from,
};

/// Top-level CLI flag overrides merged ahead of environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CliOverrides {
    /// Explicit SQLite DB file path (`--db`).
    pub db: Option<PathBuf>,
    /// Explicit author identifier (`--author`).
    pub author: Option<String>,
    /// Explicit session identifier (`--session`).
    pub session: Option<String>,
    /// Explicit workspace root path (`--workspace-root`).
    pub workspace_root: Option<String>,
}

/// Unified launch configuration parsed once at the process edge or constructed deterministically in tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchConfig {
    /// Resolved `$MEM_HOME` directory.
    pub mem_home: PathBuf,
    /// Resolved SQLite database path.
    pub db_path: PathBuf,
    /// Explicitly supplied author (`--author` or `MEM_AUTHOR`); `None` when omitted.
    ///
    /// CLI and hooks default to `"local:human"` via [`Self::author_or_default`], while `mem mcp`
    /// requires `Some` per `MCP-05`.
    pub explicit_author: Option<AuthorId>,
    /// Explicitly bound session ID (`--session` or `MEM_SESSION_ID`), if any.
    pub session_id: Option<SessionId>,
    /// Default primary scope from `MEM_SCOPE`, if set.
    pub env_scope: Option<ScopeId>,
    /// Default extra root scopes from `MEM_EXTRA_ROOTS`, if set.
    pub env_extra_roots: Vec<ScopeId>,
    /// Optional CoW parent scope from `MEM_PARENT_SCOPE`, if set.
    pub parent_scope: Option<ScopeId>,
    /// Workspace root from `--workspace-root`, `MEM_WORKSPACE_ROOT`, or current directory.
    pub workspace_root: Option<WorkspaceRoot>,
    /// Default model identifier from `MEM_MODEL_ID`, if set.
    pub model_id: Option<String>,
    /// Harness process ID for `$MEM_HOME/sessions/<pid>.session` fallback (`OPEN-06`).
    pub harness_pid: Option<u32>,
    /// Structured stderr debug diagnostics flag (`MEM_DEBUG=1`).
    pub debug: bool,
}

impl LaunchConfig {
    /// Load launch configuration from CLI overrides and the current process environment.
    ///
    /// This is the ONLY `std::env::var` / `std::env::current_dir` call site in `dk-cli`.
    #[allow(clippy::disallowed_methods)]
    pub fn from_env(overrides: &CliOverrides) -> Result<Self, KernelError> {
        let cwd = std::env::current_dir().ok();
        Self::from_lookup(overrides, cwd.as_deref(), current_parent_pid(), |key| {
            std::env::var(key).ok()
        })
    }

    /// Pure, deterministic launch configuration loader using injected `cwd`, `default_ppid`, and env lookup.
    pub fn from_lookup<F: Fn(&str) -> Option<String>>(
        overrides: &CliOverrides,
        cwd: Option<&Path>,
        default_ppid: Option<u32>,
        get_env: F,
    ) -> Result<Self, KernelError> {
        let mem_home_env = get_env("MEM_HOME");
        let user_home_env = get_env("HOME");
        let mem_home = resolve_mem_home_from(mem_home_env.as_deref(), user_home_env.as_deref());

        let db_path = if let Some(ref flag_db) = overrides.db {
            flag_db.clone()
        } else if let Some(env_db) = non_empty(get_env("MEM_DB_PATH")) {
            PathBuf::from(env_db)
        } else {
            mem_home.join(BrandConfig::DEFAULT_DB_FILENAME)
        };

        let explicit_author = match non_empty(overrides.author.clone())
            .or_else(|| non_empty(get_env("MEM_AUTHOR")))
        {
            Some(raw) => Some(AuthorId::parse(raw)?),
            None => None,
        };

        let session_id = match non_empty(overrides.session.clone())
            .or_else(|| non_empty(get_env("MEM_SESSION_ID")))
        {
            Some(raw) => Some(SessionId::parse(raw)?),
            None => None,
        };

        let env_scope = match non_empty(get_env("MEM_SCOPE")) {
            Some(raw) => Some(ScopeId::parse(raw)?),
            None => None,
        };

        let env_extra_roots = match non_empty(get_env("MEM_EXTRA_ROOTS")) {
            Some(raw) => parse_csv_scopes(&raw)?,
            None => Vec::new(),
        };

        let parent_scope = match non_empty(get_env("MEM_PARENT_SCOPE")) {
            Some(raw) => Some(ScopeId::parse(raw)?),
            None => None,
        };

        let workspace_root = match non_empty(overrides.workspace_root.clone())
            .or_else(|| non_empty(get_env("MEM_WORKSPACE_ROOT")))
        {
            Some(raw) => Some(WorkspaceRoot::parse(raw)?),
            None => cwd
                .and_then(Path::to_str)
                .and_then(|s| WorkspaceRoot::parse(s).ok()),
        };

        let model_id = non_empty(get_env("MEM_MODEL_ID"));

        let env_pid = non_empty(get_env("MEM_HARNESS_PID"));
        let harness_pid = match env_pid.as_deref() {
            Some(raw) if raw.parse::<u32>().is_ok() => resolve_harness_pid_from(Some(raw)),
            _ => default_ppid,
        };

        let debug = get_env("MEM_DEBUG").as_deref().map(str::trim) == Some("1");

        Ok(Self {
            mem_home,
            db_path,
            explicit_author,
            session_id,
            env_scope,
            env_extra_roots,
            parent_scope,
            workspace_root,
            model_id,
            harness_pid,
            debug,
        })
    }

    /// Construct a minimal deterministic `LaunchConfig` for in-process tests.
    pub fn for_test(mem_home: PathBuf, db_path: PathBuf) -> Self {
        Self {
            mem_home,
            db_path,
            explicit_author: None,
            session_id: None,
            env_scope: None,
            env_extra_roots: Vec::new(),
            parent_scope: None,
            workspace_root: None,
            model_id: None,
            harness_pid: None,
            debug: false,
        }
    }

    /// Return a copy of this configuration with explicit CLI flag overrides applied.
    pub(crate) fn with_cli_overrides(&self, overrides: &CliOverrides) -> Result<Self, KernelError> {
        let mut next = self.clone();
        if let Some(ref db) = overrides.db {
            next.db_path = db.clone();
        }
        if let Some(raw_author) = non_empty(overrides.author.clone()) {
            next.explicit_author = Some(AuthorId::parse(raw_author)?);
        }
        if let Some(raw_session) = non_empty(overrides.session.clone()) {
            next.session_id = Some(SessionId::parse(raw_session)?);
        }
        if let Some(raw_root) = non_empty(overrides.workspace_root.clone()) {
            next.workspace_root = Some(WorkspaceRoot::parse(raw_root)?);
        }
        Ok(next)
    }

    /// Return the explicitly bound author, or `"local:human"` for CLI/hook defaults.
    pub fn author_or_default(&self) -> Result<AuthorId, KernelError> {
        match &self.explicit_author {
            Some(author) => Ok(author.clone()),
            None => AuthorId::parse("local:human"),
        }
    }

    /// Build a `KernelConfig` for `self.db_path`, applying `MEM_MODEL_ID` and any live `model_override`.
    pub fn kernel_config(&self, model_override: Option<&str>) -> KernelConfig {
        let mut config = KernelConfig::for_db(&self.db_path);
        if let Some(model) = self.model_id.as_deref()
            && !model.trim().is_empty()
        {
            config.default_model_id = model.trim().to_owned();
        }
        if let Some(override_model) = model_override
            && !override_model.trim().is_empty()
        {
            config.default_model_id = override_model.trim().to_owned();
        }
        config
    }

    /// Resolve `session_id` from launch config or `$MEM_HOME/sessions/<harness_pid>.session`.
    ///
    /// Never invents a shared fallback session such as `"cli_local"` (`OPEN-06`).
    pub fn resolve_session_with_pid_fallback(&self) -> Option<SessionId> {
        if let Some(ref sid) = self.session_id {
            return Some(sid.clone());
        }
        self.harness_pid
            .and_then(|pid| read_pid_session_file(&self.mem_home, pid))
    }

    /// Build a `RequestContext` for CLI or hook operations with optional per-call session/workspace overrides.
    pub fn build_request_context(
        &self,
        scope_chain: ScopeChainRequest,
        channel: ChannelName,
        session_override: Option<SessionId>,
        workspace_override: Option<WorkspaceRoot>,
    ) -> Result<RequestContext, KernelError> {
        Ok(RequestContext {
            session_id: session_override.or_else(|| self.session_id.clone()),
            author_id: self.author_or_default()?,
            channel,
            binding: scope_chain,
            workspace_root: workspace_override.or_else(|| self.workspace_root.clone()),
        })
    }

    /// Build the transport-bound `RequestContext` for `mem mcp` (`MCP-05`, `OPEN-06`).
    ///
    /// Requires both `explicit_author` (`MEM_AUTHOR` / `--author`) and `env_scope` (`MEM_SCOPE`),
    /// and forces `channel = "mcp-tool"`.
    pub fn build_mcp_context(&self) -> Result<RequestContext, KernelError> {
        let author_id = self.explicit_author.clone().ok_or_else(|| {
            KernelError::InvalidInput(
                "MEM_AUTHOR environment variable is required to launch mem mcp (MCP-05)".to_owned(),
            )
        })?;
        let primary = self.env_scope.clone().ok_or_else(|| {
            KernelError::InvalidInput(
                "MEM_SCOPE environment variable is required to launch mem mcp (MCP-05)".to_owned(),
            )
        })?;
        Ok(RequestContext {
            session_id: self.session_id.clone(),
            author_id,
            channel: ChannelName::parse("mcp-tool")?,
            binding: ScopeChainRequest {
                primary,
                extra_roots: self.env_extra_roots.clone(),
            },
            workspace_root: self.workspace_root.clone(),
        })
    }

    /// Resolve the `ScopeChainRequest` for `mem hook` from CLI flags, `MEM_SCOPE`/`MEM_EXTRA_ROOTS`, or `"repo:default"`.
    pub fn resolve_hook_scopes(
        &self,
        cli_scope: Option<&str>,
        cli_extra_roots: &[String],
    ) -> Result<ScopeChainRequest, KernelError> {
        let primary = match cli_scope {
            Some(raw) => ScopeId::parse(raw.trim())?,
            None => match &self.env_scope {
                Some(env) => env.clone(),
                None => ScopeId::parse("repo:default")?,
            },
        };
        let mut extra_roots = parse_scope_slice(cli_extra_roots)?;
        if extra_roots.is_empty() {
            extra_roots = self.env_extra_roots.clone();
        }
        Ok(ScopeChainRequest {
            primary,
            extra_roots,
        })
    }

    /// Ensure launch-bound parent, primary, and extra root scopes exist so Day-1 operations succeed
    /// while preserving existing CoW parent lineage (`MEM_PARENT_SCOPE`).
    pub fn ensure_launch_scopes<C: Clock, F: WorkspaceFs, E: Entropy>(
        &self,
        kernel: &Kernel<C, F, E>,
        scope_chain: &ScopeChainRequest,
    ) -> Result<(), KernelError> {
        if let Some(ref parent_id) = self.parent_scope {
            ensure_scope_preserving_existing(kernel, parent_id, None)?;
        }
        ensure_scope_preserving_existing(kernel, &scope_chain.primary, self.parent_scope.as_ref())?;
        for extra in &scope_chain.extra_roots {
            ensure_scope_preserving_existing(kernel, extra, None)?;
        }
        Ok(())
    }
}

fn ensure_scope_preserving_existing<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    id: &ScopeId,
    parent_id: Option<&ScopeId>,
) -> Result<(), KernelError> {
    match kernel.ensure_scope(EnsureScopeRequest {
        id: id.clone(),
        parent_id: parent_id.cloned(),
        ephemeral: false,
        protected: false,
    }) {
        Ok(_) => Ok(()),
        // Preserve existing CoW lineage if this scope was previously created with a different parent.
        Err(KernelError::InvalidInput(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn non_empty(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn parse_csv_scopes(raw: &str) -> Result<Vec<ScopeId>, KernelError> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            out.push(ScopeId::parse(trimmed)?);
        }
    }
    Ok(out)
}

pub(crate) fn parse_scope_slice(raw: &[String]) -> Result<Vec<ScopeId>, KernelError> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(ScopeId::parse(trimmed)?);
        }
    }
    Ok(out)
}
