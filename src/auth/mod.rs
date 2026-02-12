//! Módulo de Autorizações
//!
//! Implementa State Machine e serviço de autorização

pub mod service;
pub mod state;

pub use service::{AuthError, AuthService};
pub use state::{
    compute_auth_key, AuthKey, AuthState, StateIndex, StateTransition, ValidationError,
    VerifyResponse, STATE_ACTIVE, STATE_BLOCKED,
};
