//! Tool registry: the closed set of primitives the reasoner may call.
//!
//! A tool is a primitive with one clear, bounded, observable effect.
//! Scanners with embedded playbooks are never registered here.

/// Definition of one registered tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
}

/// The closed tool set for a run.
pub struct Registry {
    tools: Vec<ToolDef>,
}

impl Registry {
    /// Registry for the MVP slice: one non-destructive native execution primitive.
    #[must_use]
    pub fn lab() -> Self {
        Self {
            tools: vec![ToolDef {
                name: "exec",
                description: "Run one non-destructive native OS command on the scoped target with hard timeout and output truncation.",
            }],
        }
    }

    /// All registered tool names.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.tools.iter().map(|t| t.name).collect()
    }

    /// Resolve a tool by name; unregistered names are uncallable.
    #[must_use]
    pub fn resolve(&self, name: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_registered_tools_resolve() {
        let reg = Registry::lab();
        assert!(reg.resolve("exec").is_some());
        assert!(reg.resolve("nmap").is_none());
        assert_eq!(reg.names(), vec!["exec"]);
    }
}
