//! Serviço de Autorização
//!
//! Combina autenticação Gov.br com State Machine

use std::sync::Arc;
use tokio::sync::mpsc;

use crate::govbr::AuthenticatedUser;

use super::state::{
    compute_auth_key, AuthKey, AuthState, StateIndex, StateTransition, ValidationError,
    VerifyResponse,
};

/// Serviço principal de autorização
pub struct AuthService {
    /// Índice de estados em memória
    index: Arc<StateIndex>,

    /// Canal para persistência assíncrona (opcional)
    persist_tx: Option<mpsc::Sender<StateTransition>>,
}

impl AuthService {
    /// Cria novo serviço
    pub fn new() -> Self {
        Self {
            index: Arc::new(StateIndex::new()),
            persist_tx: None,
        }
    }

    /// Cria serviço com canal de persistência
    pub fn with_persistence(persist_tx: mpsc::Sender<StateTransition>) -> Self {
        Self {
            index: Arc::new(StateIndex::new()),
            persist_tx: Some(persist_tx),
        }
    }

    /// Verifica autorização - O(1), sem I/O
    #[inline]
    pub fn verify(
        &self,
        guardian_sub_hash: &[u8; 32],
        child_id: &str,
        game_id: &str,
    ) -> VerifyResponse {
        let key = compute_auth_key(guardian_sub_hash, child_id, game_id);
        self.verify_by_key(&key)
    }

    /// Verifica por key pré-computada - O(1)
    #[inline]
    pub fn verify_by_key(&self, key: &AuthKey) -> VerifyResponse {
        let state = self.index.get_or_genesis(key);

        VerifyResponse {
            authorized: state.is_active(),
            nonce: state.nonce,
            commitment_hash: state.last_hash,
            last_updated: state.updated_at,
        }
    }

    /// Processa autorização (GRANT)
    pub async fn grant(
        &self,
        user: &AuthenticatedUser,
        child_id: &str,
        game_id: &str,
        min_level: &str,
    ) -> Result<VerifyResponse, AuthError> {
        // Verifica nível mínimo
        if !user.meets_level(min_level) {
            return Err(AuthError::InsufficientLevel {
                required: min_level.to_string(),
                got: user.level.clone(),
            });
        }

        let key = compute_auth_key(&user.sub_hash, child_id, game_id);

        // Busca estado atual
        let current = self.index.get_or_genesis(&key);

        // Cria transição
        let transition = StateTransition::grant(
            key,
            &current,
            user.sub_hash,
            user.auth_time as u64,
            &user.nonce,
            user.level.clone(),
            user.amr.clone(),
            child_id.to_string(),
            game_id.to_string(),
        );

        // Valida
        transition
            .validate(&current)
            .map_err(AuthError::ValidationError)?;

        // Aplica novo estado
        let new_state = transition.apply();
        self.index.set(key, new_state);

        // Envia para persistência (não bloqueia)
        if let Some(tx) = &self.persist_tx {
            let _ = tx.try_send(transition);
        }

        Ok(VerifyResponse {
            authorized: true,
            nonce: new_state.nonce,
            commitment_hash: new_state.last_hash,
            last_updated: new_state.updated_at,
        })
    }

    /// Processa revogação (REVOKE)
    pub async fn revoke(
        &self,
        user: &AuthenticatedUser,
        child_id: &str,
        game_id: &str,
    ) -> Result<VerifyResponse, AuthError> {
        let key = compute_auth_key(&user.sub_hash, child_id, game_id);

        // Busca estado atual
        let current = self.index.get_or_genesis(&key);

        // Verifica se está ativo (faz sentido revogar?)
        if !current.is_active() {
            return Err(AuthError::AlreadyRevoked);
        }

        // Cria transição
        let transition = StateTransition::revoke(
            key,
            &current,
            user.sub_hash,
            user.auth_time as u64,
            &user.nonce,
            user.level.clone(),
            user.amr.clone(),
            child_id.to_string(),
            game_id.to_string(),
        );

        // Valida
        transition
            .validate(&current)
            .map_err(AuthError::ValidationError)?;

        // Aplica novo estado
        let new_state = transition.apply();
        self.index.set(key, new_state);

        // Envia para persistência
        if let Some(tx) = &self.persist_tx {
            let _ = tx.try_send(transition);
        }

        Ok(VerifyResponse {
            authorized: false,
            nonce: new_state.nonce,
            commitment_hash: new_state.last_hash,
            last_updated: new_state.updated_at,
        })
    }

    /// Busca estado atual de uma autorização
    pub fn get_state(
        &self,
        guardian_sub_hash: &[u8; 32],
        child_id: &str,
        game_id: &str,
    ) -> AuthState {
        let key = compute_auth_key(guardian_sub_hash, child_id, game_id);
        self.index.get_or_genesis(&key)
    }

    /// Número de autorizações no índice
    pub fn authorization_count(&self) -> usize {
        self.index.len()
    }
}

impl Default for AuthService {
    fn default() -> Self {
        Self::new()
    }
}

/// Erros do serviço de autorização
#[derive(Debug)]
pub enum AuthError {
    ValidationError(ValidationError),
    InsufficientLevel { required: String, got: String },
    AlreadyRevoked,
    NotFound,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidationError(e) => write!(f, "Erro de validação: {}", e),
            Self::InsufficientLevel { required, got } => {
                write!(f, "Nível insuficiente: requer {}, tem {}", required, got)
            }
            Self::AlreadyRevoked => write!(f, "Autorização já revogada"),
            Self::NotFound => write!(f, "Autorização não encontrada"),
        }
    }
}

impl std::error::Error for AuthError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_user(level: &str) -> AuthenticatedUser {
        AuthenticatedUser {
            sub_hash: [1u8; 32],
            name: Some("Test User".to_string()),
            auth_time: chrono::Utc::now().timestamp(),
            nonce: "test-nonce-123".to_string(),
            level: level.to_string(),
            amr: vec!["passwd".to_string()],
            reliability_ids: vec![],
        }
    }

    #[tokio::test]
    async fn test_grant_and_verify() {
        let service = AuthService::new();
        let user = mock_user("silver");

        // Grant
        let result = service.grant(&user, "child1", "roblox", "silver").await;
        assert!(result.is_ok());

        let response = result.unwrap();
        assert!(response.authorized);
        assert_eq!(response.nonce, 1);

        // Verify
        let verify = service.verify(&user.sub_hash, "child1", "roblox");
        assert!(verify.authorized);
    }

    #[tokio::test]
    async fn test_grant_insufficient_level() {
        let service = AuthService::new();
        let user = mock_user("bronze");

        let result = service.grant(&user, "child1", "game", "silver").await;
        assert!(matches!(result, Err(AuthError::InsufficientLevel { .. })));
    }

    #[tokio::test]
    async fn test_revoke() {
        let service = AuthService::new();
        let user = mock_user("silver");

        // Grant primeiro
        service
            .grant(&user, "child1", "game", "bronze")
            .await
            .unwrap();

        // Precisa criar novo user com auth_time maior para revogar
        let mut user2 = mock_user("silver");
        user2.auth_time = chrono::Utc::now().timestamp() + 1;
        user2.nonce = "new-nonce".to_string();

        // Revoke
        let result = service.revoke(&user2, "child1", "game").await;
        assert!(result.is_ok());
        assert!(!result.unwrap().authorized);

        // Verify
        let verify = service.verify(&user.sub_hash, "child1", "game");
        assert!(!verify.authorized);
    }
}
