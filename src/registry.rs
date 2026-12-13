//! Tool registry: the closed set of tools the reasoner may call.
//!
//! A tool is a primitive with one clear, bounded, observable effect.
//! Scanners with internal playbooks are not registered here.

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
    /// Registry for the lab slice: exactly one primitive.
    #[must_use]
    pub fn lab() -> Self {
        Self {
            tools: vec![ToolDef {
                name: "lab_exec",
                description:
                    "Run one allowlisted native command inside the lab target container, bounded by timeout. No shell.",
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
        assert!(reg.resolve("lab_exec").is_some());
        assert!(reg.resolve("nmap").is_none());
        assert_eq!(reg.names(), vec!["lab_exec"]);
    }
}
