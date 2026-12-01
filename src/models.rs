use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// A single node placed on the workflow canvas.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
