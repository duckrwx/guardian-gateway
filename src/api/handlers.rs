//! API HTTP Handlers
//!
//! Endpoints para:
//! - Iniciar fluxo de autorização
//! - Callback do Gov.br
//! - Verificar autorização (para jogos)
//! - Revogar autorização

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Redirect, Response},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

use crate::auth::{AuthService, VerifyResponse};
use crate::audit::AuditBox;
use crate::config::GovBrConfig;
use crate::govbr::{AuthContext, AuthSession, AuthenticatedUser, GovBrClient};

/// Estado compartilhado da aplicação
pub struct AppState {
    pub govbr: GovBrClient,
    pub auth: AuthService,
    pub audit: Arc<AuditBox>,
    pub sessions: RwLock<HashMap<String, AuthSession>>,
}

impl AppState {
    pub fn new(config: GovBrConfig, audit_path: &str) -> Self {
        Self {
            govbr: GovBrClient::new(config),
            auth: AuthService::new(),
            audit: Arc::new(AuditBox::open(audit_path).expect("Failed to open audit box")),
            sessions: RwLock::new(HashMap::new()),
        }
    }
}

// ============================================================================
// Request/Response DTOs
// ============================================================================

/// Request para iniciar autorização
#[derive(Debug, Deserialize)]
pub struct StartAuthRequest {
    pub child_id: String,
    pub game_id: String,
    pub action: Option<String>, // "grant" ou "revoke", default "grant"
}

/// Response do início de autorização
#[derive(Debug, Serialize)]
pub struct StartAuthResponse {
    pub redirect_url: String,
    pub session_id: String,
}

/// Query params do callback
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: String,
    pub state: String,
}

/// Response do callback
#[derive(Debug, Serialize)]
pub struct CallbackResponse {
    pub success: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<VerifyResponse>,
}

/// Request de verificação
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub guardian_hash: String, // Hex encoded
    pub child_id: String,
    pub game_id: String,
}

/// Response de erro
#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
    pub code: String,
}

// ============================================================================
// Handlers
// ============================================================================

/// Health check
pub async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "service": "guardian-gateway",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

/// Estatísticas
pub async fn stats(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let sessions = state.sessions.read().await.len();
    let authorizations = state.auth.authorization_count();
    let audit_entries = state.audit.count();

    Json(serde_json::json!({
        "active_sessions": sessions,
        "authorizations": authorizations,
        "audit_entries": audit_entries
    }))
}

/// Inicia fluxo de autorização
///
/// POST /auth/start
/// Body: { child_id, game_id, action? }
/// Returns: { redirect_url, session_id }
pub async fn start_auth(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StartAuthRequest>,
) -> Result<Json<StartAuthResponse>, AppError> {
    // Valida inputs
    if req.child_id.is_empty() || req.game_id.is_empty() {
        return Err(AppError::BadRequest("child_id e game_id são obrigatórios".into()));
    }

    // Cria contexto
    let action = req.action.unwrap_or_else(|| "grant".to_string());
    let context = AuthContext {
        child_id: req.child_id,
        game_id: req.game_id,
        action,
    };

    // Cria sessão
    let session = AuthSession::new(context);
    let session_id = session.state.clone();

    // Gera URL de autorização
    let redirect_url = state.govbr.build_authorize_url(&session);

    // Armazena sessão
    state.sessions.write().await.insert(session_id.clone(), session);

    Ok(Json(StartAuthResponse {
        redirect_url,
        session_id,
    }))
}

/// Callback do Gov.br
///
/// GET /auth/callback?code=...&state=...
pub async fn callback(
    State(state): State<Arc<AppState>>,
    Query(query): Query<CallbackQuery>,
) -> Result<Json<CallbackResponse>, AppError> {
    // Busca sessão
    let session = state
        .sessions
        .write()
        .await
        .remove(&query.state)
        .ok_or_else(|| AppError::BadRequest("Sessão não encontrada ou expirada".into()))?;

    // Processa callback do Gov.br
    let user = state
        .govbr
        .process_callback(&query.code, &query.state, &session)
        .await
        .map_err(|e| AppError::AuthError(e.to_string()))?;

    // Verifica nível mínimo (Prata)
    if !user.meets_level("silver") {
        return Err(AppError::InsufficientLevel {
            required: "silver".into(),
            got: user.level.clone(),
        });
    }

    // Executa ação
    let authorization = match session.context.action.as_str() {
        "grant" => {
            state
                .auth
                .grant(&user, &session.context.child_id, &session.context.game_id, "silver")
                .await
                .map_err(|e| AppError::AuthError(e.to_string()))?
        }
        "revoke" => {
            state
                .auth
                .revoke(&user, &session.context.child_id, &session.context.game_id)
                .await
                .map_err(|e| AppError::AuthError(e.to_string()))?
        }
        _ => return Err(AppError::BadRequest("Ação inválida".into())),
    };

    Ok(Json(CallbackResponse {
        success: true,
        message: format!(
            "Autorização {} com sucesso",
            if session.context.action == "grant" {
                "concedida"
            } else {
                "revogada"
            }
        ),
        authorization: Some(authorization),
    }))
}

/// Verifica autorização (para jogos)
///
/// POST /verify
/// Body: { guardian_hash, child_id, game_id }
pub async fn verify(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, AppError> {
    // Decodifica hash do guardian
    let guardian_hash: [u8; 32] = hex::decode(&req.guardian_hash)
        .map_err(|_| AppError::BadRequest("guardian_hash inválido".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("guardian_hash deve ter 32 bytes".into()))?;

    // Verifica (O(1))
    let response = state.auth.verify(&guardian_hash, &req.child_id, &req.game_id);

    Ok(Json(response))
}

/// Verifica autorização (GET simples para testes)
///
/// GET /verify/:guardian_hash/:child_id/:game_id
pub async fn verify_get(
    State(state): State<Arc<AppState>>,
    axum::extract::Path((guardian_hash, child_id, game_id)): axum::extract::Path<(String, String, String)>,
) -> Result<Json<VerifyResponse>, AppError> {
    let guardian_hash: [u8; 32] = hex::decode(&guardian_hash)
        .map_err(|_| AppError::BadRequest("guardian_hash inválido".into()))?
        .try_into()
        .map_err(|_| AppError::BadRequest("guardian_hash deve ter 32 bytes".into()))?;

    let response = state.auth.verify(&guardian_hash, &child_id, &game_id);

    Ok(Json(response))
}

/// Verifica integridade do Audit Box
///
/// GET /audit/verify
pub async fn audit_verify(
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::audit::VerifyResult>, AppError> {
    let result = state
        .audit
        .verify_chain()
        .map_err(|e| AppError::InternalError(e.to_string()))?;

    Ok(Json(result))
}

/// Exporta relatório para disputa
///
/// GET /audit/report?guardian_hash=...&child_id=...&game_id=...
#[derive(Debug, Deserialize)]
pub struct ReportQuery {
    pub guardian_hash: String,
    pub child_id: String,
    pub game_id: String,
}

pub async fn audit_report(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ReportQuery>,
) -> Result<Json<crate::audit::LegalReport>, AppError> {
    let report = state
        .audit
        .generate_legal_report(&query.guardian_hash, &query.child_id, &query.game_id)
        .map_err(|e| AppError::InternalError(e.to_string()))?;

    Ok(Json(report))
}

// ============================================================================
// Error Handling
// ============================================================================

#[derive(Debug)]
pub enum AppError {
    BadRequest(String),
    AuthError(String),
    InsufficientLevel { required: String, got: String },
    NotFound(String),
    InternalError(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, "BAD_REQUEST", msg),
            AppError::AuthError(msg) => (StatusCode::UNAUTHORIZED, "AUTH_ERROR", msg),
            AppError::InsufficientLevel { required, got } => (
                StatusCode::FORBIDDEN,
                "INSUFFICIENT_LEVEL",
                format!("Nível mínimo: {}, conta: {}", required, got),
            ),
            AppError::NotFound(msg) => (StatusCode::NOT_FOUND, "NOT_FOUND", msg),
            AppError::InternalError(msg) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", msg)
            }
        };

        let body = Json(ErrorResponse {
            error: message,
            code: code.to_string(),
        });

        (status, body).into_response()
    }
}
