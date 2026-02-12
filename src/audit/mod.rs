//! Módulo de Auditoria
//!
//! Implementa Audit Box para registro imutável

pub mod r#box;

pub use r#box::{AuditBox, AuditEntry, LegalReport, TransitionData, VerifyResult};
