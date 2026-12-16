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
    /// Registry for the current slice: exec plus the bounded connect primitive.
    #[must_use]
    pub fn lab() -> Self {
        Self {
            tools: vec![
                ToolDef {
                    name: "exec",
                    description: "Run one non-destructive native OS command on the scoped target with hard timeout and output truncation.",
                },
                ToolDef {
                    name: "connect_bounded",
                    description: "Perform one bounded HTTP/1.1 GET fetch (http:// or https:// via rustls, certificate verification always on) from the scoped network position (foothold via SSH, or the operator host directly for a direct egress transport); the origin must be in the scope connect_allowlist / osint_allowlist and the tool is high-impact (requires evidence_refs). The full URL including any query string is sent verbatim on the wire, while observations and audit logs show only ?[query-redacted] and query_keys=[...] (query values never persist, so report query keys rather than values).",
                },
            ],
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
        assert!(reg.resolve("connect_bounded").is_some());
        assert!(reg.resolve("nmap").is_none());
        assert_eq!(reg.names(), vec!["exec", "connect_bounded"]);
    }
}
