//! Guardian Gateway Library
//!
//! Gateway de Identidade Soberana para controle parental
//! com integração Gov.br.

pub mod api;
pub mod audit;
pub mod auth;
pub mod config;
pub mod govbr;

pub use api::AppState;
pub use auth::AuthService;
pub use audit::AuditBox;
pub use config::{AppConfig, GovBrConfig, ServerConfig};
pub use govbr::{AuthenticatedUser, GovBrClient};
