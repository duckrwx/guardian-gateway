//! Router da API

use axum::{
    routing::{get, post},
    Router,
};
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

use super::handlers::{
    audit_report, audit_verify, callback, health, start_auth, stats, verify, verify_get, AppState,
};

/// Cria router da aplicação
pub fn create_router(state: Arc<AppState>) -> Router {
    // CORS permissivo para desenvolvimento
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        // Health & Stats
        .route("/health", get(health))
        .route("/stats", get(stats))
        // Auth flow
        .route("/auth/start", post(start_auth))
        .route("/auth/callback", get(callback))
        // Verificação (para jogos)
        .route("/verify", post(verify))
        .route("/verify/{guardian_hash}/{child_id}/{game_id}", get(verify_get))
        // Audit
        .route("/audit/verify", get(audit_verify))
        .route("/audit/report", get(audit_report))
        // State & Middleware
        .with_state(state)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
}
