//! Módulo de integração com Gov.br
//!
//! Implementa autenticação OIDC com Login Único Gov.br

pub mod client;

pub use client::{
    AuthContext, AuthSession, AuthenticatedUser, GovBrClient, IdTokenClaims,
    OidcError, ReliabilityInfo, TokenResponse,
};
