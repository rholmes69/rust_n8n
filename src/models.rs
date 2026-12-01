use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Per-node behaviour settings (n8n's "Settings" tab).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeSettings {
    /// Retry the node when it fails.
    pub retry_on_fail: bool,
    /// Attempts in total when retrying (1–10, default 3).
    pub max_tries: u32,
    /// Milliseconds between attempts (default 1000, max 60000).
    pub wait_between_tries: u64,
    /// "stop" (default) fails the execution; "continue" passes the input items on with an `error` field.
    pub on_error: String,
    /// Free-text note shown in the editor.
    pub notes: String,
}

impl NodeSettings {
    pub fn is_default(&self) -> bool {
        *self == NodeSettings::default()
    }
    pub fn tries(&self) -> u32 {
        if !self.retry_on_fail { 1 } else if self.max_tries == 0 { 3 } else { self.max_tries.clamp(1, 10) }
    }
    pub fn wait_ms(&self) -> u64 {
        if self.wait_between_tries == 0 { 1000 } else { self.wait_between_tries.min(60_000) }
    }
    pub fn continue_on_error(&self) -> bool {
        self.on_error == "continue"
    }
}

/// Workflow-level settings.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct WorkflowSettings {
    /// Workflow (with an Error Trigger) to run when a production execution fails.
    pub error_workflow: String,
    /// Tagged as handling PHI: outbound calls only to PHI-approved hosts, and the
    /// Copilot never sends item values to a cloud model.
    pub contains_phi: bool,
    /// An admin confirmed this workflow never handles PHI, so cloud AI may be used on it
    /// even when "treat every workflow as PHI" is on. Ignored when `contains_phi` is set.
    pub verified_no_phi: bool,
}

/// A single node placed on the workflow canvas.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Node {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub node_type: String,
    #[serde(default)]
    pub position: [f64; 2],
    #[serde(default)]
    pub parameters: Map<String, Value>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "NodeSettings::is_default")]
    pub settings: NodeSettings,
}

/// A directed edge: `source` output port -> `target` input port.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub source: String,
    #[serde(default)]
    pub source_output: usize,
    pub target: String,
    #[serde(default)]
    pub target_input: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Workflow {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub settings: WorkflowSettings,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

impl Workflow {
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Basic structural validation run before saving.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("workflow name is required".into());
        }
        let mut names = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for n in &self.nodes {
            if !["", "stop", "continue"].contains(&n.settings.on_error.as_str()) {
                return Err(format!("'{}': on error must be stop or continue", n.name));
            }
            if !ids.insert(&n.id) {
                return Err(format!("duplicate node id '{}'", n.id));
            }
            if !names.insert(&n.name) {
                return Err(format!("duplicate node name '{}'", n.name));
            }
            if crate::nodes::describe(&n.node_type).is_none() {
                return Err(format!("unknown node type '{}'", n.node_type));
            }
        }
        for c in &self.connections {
            if self.node(&c.source).is_none() || self.node(&c.target).is_none() {
                return Err("connection references a missing node".into());
            }
        }
        Ok(())
    }
}

/// Items flowing between nodes are JSON objects.
pub type Item = Value;
pub type Items = Vec<Item>;
