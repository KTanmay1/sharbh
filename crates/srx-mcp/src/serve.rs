//! Inbound tool gate: external MCP clients reach Sharbh tools only through [`McpRouter`].
//!
//! Every call needs an explicit per-tool grant, passes one `Cedar` `CallMcp` check, and
//! consumes a single-use [`crate::McpLinearPermit`] nonce before the tool runs.

use crate::app_control::APP_CONTROL_SERVER_ID;
use crate::policy::{McpCallAuthRequest, McpError, McpRouter, McpScopePolicy, McpServerSpec};
use serde_json::Value;
use srx_proto::{ActionRisk, ConfigLayer, EgressTier, SessionId, TrustRank};

/// Placeholder launcher path. The served tools run in-process and nothing spawns this path.
const IN_PROCESS_LAUNCHER: &str = "/builtin/srx";
/// Lifetime of one permit between authorization and consumption.
const SERVE_PERMIT_TTL_NS: i64 = 5_000_000_000;

/// One first-party tool offered to external MCP clients.
#[derive(Clone, Debug, PartialEq)]
pub struct ServedToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub action_risk: ActionRisk,
}

/// Operator choices for one inbound MCP serving session.
#[derive(Clone, Debug)]
pub struct ServedToolGateConfig {
    pub session_id: SessionId,
    /// `AirgapLocal` denies every call (baseline invariant `inv-5a`).
    pub egress_tier: EgressTier,
    /// Explicit per-tool grants. An empty list grants nothing.
    pub allowed_tools: Vec<String>,
    /// Permits a granted tool that writes state.
    pub allow_mutations: bool,
}

/// Router-backed policy gate for inbound MCP `tools/list` and `tools/call`.
pub struct ServedToolGate {
    router: McpRouter,
    scope: McpScopePolicy,
    egress_tier: EgressTier,
    allow_mutations: bool,
}

impl ServedToolGate {
    /// Registers `tools` in a new router with the baseline policy.
    ///
    /// Returns [`McpError::ToolNotFound`] when a grant names an unknown tool.
    pub fn new(tools: &[ServedToolDef], config: ServedToolGateConfig) -> Result<Self, McpError> {
        Self::with_receipt_key(tools, config, [0u8; 32])
    }

    /// Registers `tools` in a new router backed by a baseline policy with `receipt_verifying_key`.
    pub fn with_receipt_key(
        tools: &[ServedToolDef],
        config: ServedToolGateConfig,
        receipt_verifying_key: [u8; 32],
    ) -> Result<Self, McpError> {
        let engine = srx_policy::CedarPolicyEngine::new(receipt_verifying_key).map_err(|e| {
            McpError::PolicyDenied {
                reason: format!("failed to load baseline policy: {e}"),
            }
        })?;
        Self::with_policy(tools, config, Box::new(engine))
    }

    /// Registers `tools` in a new router backed by a caller-supplied [`srx_policy::PolicyEngine`].
    ///
    /// Returns [`McpError::ToolNotFound`] when a grant names an unknown tool.
    pub fn with_policy(
        tools: &[ServedToolDef],
        config: ServedToolGateConfig,
        policy: Box<dyn srx_policy::PolicyEngine>,
    ) -> Result<Self, McpError> {
        let mut router = McpRouter::new(policy);
        router.register_server(McpServerSpec {
            server_id: APP_CONTROL_SERVER_ID.to_owned(),
            binary_path: IN_PROCESS_LAUNCHER.to_owned(),
            expected_sha256: None,
            args: Vec::new(),
            env_allowlist: Vec::new(),
        })?;
        for tool in tools {
            router.register_tool(
                APP_CONTROL_SERVER_ID,
                tool.name.as_str(),
                tool.description.as_str(),
                tool.input_schema.to_string(),
                tool.action_risk,
            )?;
        }
        for name in &config.allowed_tools {
            if router.tool_entry(APP_CONTROL_SERVER_ID, name).is_none() {
                return Err(unknown_tool(name));
            }
        }
        let scope = McpScopePolicy {
            session_id: config.session_id,
            mode: "plan".to_owned(),
            allowed_servers: vec![APP_CONTROL_SERVER_ID.to_owned()],
            config_layer: ConfigLayer::UserGlobal,
            plan_readonly_allowlist: config
                .allowed_tools
                .into_iter()
                .map(|name| (APP_CONTROL_SERVER_ID.to_owned(), name))
                .collect(),
        };
        Ok(Self {
            router,
            scope,
            egress_tier: config.egress_tier,
            allow_mutations: config.allow_mutations,
        })
    }

    /// Lists the registered tools in name order.
    pub fn tools(&self) -> Result<Vec<ServedToolDef>, McpError> {
        self.router
            .list_tool_stubs(&self.scope, APP_CONTROL_SERVER_ID)?
            .into_iter()
            .map(|stub| {
                let entry = self
                    .router
                    .tool_entry(APP_CONTROL_SERVER_ID, &stub.name)
                    .ok_or_else(|| unknown_tool(&stub.name))?;
                let input_schema = serde_json::from_str(&entry.schema_json).map_err(|_| {
                    McpError::FrameInvalid {
                        reason: "served tool schema is not JSON".to_owned(),
                    }
                })?;
                Ok(ServedToolDef {
                    name: stub.name,
                    description: stub.summary_stub,
                    input_schema,
                    action_risk: entry.action_risk,
                })
            })
            .collect()
    }

    /// Authorizes one invocation and consumes its single-use permit.
    pub fn authorize(&self, tool_name: &str, args_json: &str, now_ns: i64) -> Result<(), McpError> {
        let entry = self
            .router
            .tool_entry(APP_CONTROL_SERVER_ID, tool_name)
            .ok_or_else(|| unknown_tool(tool_name))?;
        let granted = self
            .scope
            .allows_plan_readonly_tool(APP_CONTROL_SERVER_ID, tool_name);
        let mut scope = self.scope.clone();
        // `plan` mode makes Cedar deny each call without a grant and each mutation.
        if granted && self.allow_mutations && entry.action_risk != ActionRisk::ReadOnly {
            scope.mode = "build".to_owned();
        }
        let mut request = McpCallAuthRequest::new(
            &scope,
            APP_CONTROL_SERVER_ID,
            tool_name,
            entry.stub.schema_digest,
            now_ns,
        );
        request.egress_tier = self.egress_tier;
        request.pinned_allowlist_match = granted;
        request.source_trust_rank = TrustRank::UntrustedExternal;
        let permit = self
            .router
            .authorize_linear_call(&request, args_json, SERVE_PERMIT_TTL_NS)?;
        self.router
            .consume_linear_permit(permit, scope.session_id, args_json, now_ns)?;
        Ok(())
    }
}

fn unknown_tool(tool_name: &str) -> McpError {
    McpError::ToolNotFound {
        server_id: APP_CONTROL_SERVER_ID.to_owned(),
        tool_name: tool_name.to_owned(),
    }
}
