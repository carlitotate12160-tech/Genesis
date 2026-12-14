//! Genesis core library.

// Public types intentionally repeat their module name (Scope, State, AuditLog,
// ExecOutcome, ...): the module is the domain, the type is the concept.
#![allow(clippy::module_name_repetitions)]

pub mod audit;
pub mod exec;
pub mod registry;
pub mod scope;
pub mod state;
pub mod validator;
