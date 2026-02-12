//! State Machine de Autorizações
//!
//! Implementa o sistema de autorizações com:
//! - Estado binário (0 = blocked, 1 = active)
//! - Nonce sequencial para ordenação
//! - Hash encadeado para integridade
//! - Lookup O(1)

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::RwLock;

/// Estado binário
pub const STATE_BLOCKED: u8 = 0;
pub const STATE_ACTIVE: u8 = 1;

/// Chave de autorização: H(guardian_sub ++ child_id ++ game_id)
pub type AuthKey = [u8; 32];

/// Estado compacto de uma autorização (49 bytes)
#[derive(Debug, Clone, Copy)]
pub struct AuthState {
    /// Sequence number - incrementa a cada transação
    pub nonce: u64,

    /// Estado binário: 0 = blocked, 1 = active
    pub state: u8,

    /// Hash da última transação (para encadeamento)
    pub last_hash: [u8; 32],

    /// Timestamp da última atualização
    pub updated_at: u64,
}

impl Default for AuthState {
    fn default() -> Self {
        Self::genesis()
    }
}

impl AuthState {
    /// Estado inicial (nunca autorizado)
    pub fn genesis() -> Self {
        AuthState {
            nonce: 0,
            state: STATE_BLOCKED,
            last_hash: [0u8; 32],
            updated_at: 0,
        }
    }

    /// Próximo nonce
    #[inline]
    pub fn next_nonce(&self) -> u64 {
        self.nonce.saturating_add(1)
    }

    /// Está ativo?
    #[inline]
    pub fn is_active(&self) -> bool {
        self.state == STATE_ACTIVE
    }

    /// Serializa para bytes (49 bytes)
    pub fn to_bytes(&self) -> [u8; 49] {
        let mut buf = [0u8; 49];
        buf[0..8].copy_from_slice(&self.nonce.to_le_bytes());
        buf[8] = self.state;
        buf[9..41].copy_from_slice(&self.last_hash);
        buf[41..49].copy_from_slice(&self.updated_at.to_le_bytes());
        buf
    }

    /// Deserializa de bytes
    pub fn from_bytes(buf: &[u8; 49]) -> Self {
        AuthState {
            nonce: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            state: buf[8],
            last_hash: buf[9..41].try_into().unwrap(),
            updated_at: u64::from_le_bytes(buf[41..49].try_into().unwrap()),
        }
    }
}

/// Transição de estado
#[derive(Debug, Clone)]
pub struct StateTransition {
    /// Chave de autorização
    pub key: AuthKey,

    /// Nonce desta transação
    pub nonce: u64,

    /// Hash do estado anterior
    pub prev_hash: [u8; 32],

    /// Hash do subject do responsável (H(CPF))
    pub guardian_sub_hash: [u8; 32],

    /// Timestamp da autenticação Gov.br
    pub auth_time: u64,

    /// Hash do nonce OIDC (prova de freshness)
    pub oidc_nonce_hash: [u8; 16],

    /// Nível da conta Gov.br
    pub acr: String,

    /// Métodos de autenticação
    pub amr: Vec<String>,

    /// Novo estado
    pub new_state: u8,

    /// ID do menor (pseudônimo)
    pub child_id: String,

    /// ID do jogo/plataforma
    pub game_id: String,

    /// Timestamp de criação
    pub created_at: u64,
}

/// Erro de validação
#[derive(Debug, Clone)]
pub enum ValidationError {
    InvalidNonce { expected: u64, got: u64 },
    InvalidPrevHash,
    StaleAuth,
    InsufficientLevel { required: String, got: String },
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidNonce { expected, got } => {
                write!(f, "Nonce inválido: esperado {}, recebido {}", expected, got)
            }
            Self::InvalidPrevHash => write!(f, "Hash anterior inválido"),
            Self::StaleAuth => write!(f, "Autenticação muito antiga"),
            Self::InsufficientLevel { required, got } => {
                write!(f, "Nível insuficiente: requer {}, tem {}", required, got)
            }
        }
    }
}

impl StateTransition {
    /// Cria transição de GRANT (→ ACTIVE)
    pub fn grant(
        key: AuthKey,
        current: &AuthState,
        guardian_sub_hash: [u8; 32],
        auth_time: u64,
        oidc_nonce: &str,
        acr: String,
        amr: Vec<String>,
        child_id: String,
        game_id: String,
    ) -> Self {
        let mut nonce_hasher = Sha256::new();
        nonce_hasher.update(oidc_nonce.as_bytes());
        let nonce_hash = nonce_hasher.finalize();
        let mut oidc_nonce_hash = [0u8; 16];
        oidc_nonce_hash.copy_from_slice(&nonce_hash[..16]);

        StateTransition {
            key,
            nonce: current.next_nonce(),
            prev_hash: current.last_hash,
            guardian_sub_hash,
            auth_time,
            oidc_nonce_hash,
            acr,
            amr,
            new_state: STATE_ACTIVE,
            child_id,
            game_id,
            created_at: chrono::Utc::now().timestamp() as u64,
        }
    }

    /// Cria transição de REVOKE (→ BLOCKED)
    pub fn revoke(
        key: AuthKey,
        current: &AuthState,
        guardian_sub_hash: [u8; 32],
        auth_time: u64,
        oidc_nonce: &str,
        acr: String,
        amr: Vec<String>,
        child_id: String,
        game_id: String,
    ) -> Self {
        let mut nonce_hasher = Sha256::new();
        nonce_hasher.update(oidc_nonce.as_bytes());
        let nonce_hash = nonce_hasher.finalize();
        let mut oidc_nonce_hash = [0u8; 16];
        oidc_nonce_hash.copy_from_slice(&nonce_hash[..16]);

        StateTransition {
            key,
            nonce: current.next_nonce(),
            prev_hash: current.last_hash,
            guardian_sub_hash,
            auth_time,
            oidc_nonce_hash,
            acr,
            amr,
            new_state: STATE_BLOCKED,
            child_id,
            game_id,
            created_at: chrono::Utc::now().timestamp() as u64,
        }
    }

    /// Calcula hash desta transação
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.key);
        hasher.update(&self.nonce.to_le_bytes());
        hasher.update(&self.prev_hash);
        hasher.update(&self.guardian_sub_hash);
        hasher.update(&self.auth_time.to_le_bytes());
        hasher.update(&self.oidc_nonce_hash);
        hasher.update(&[self.new_state]);
        hasher.update(&self.created_at.to_le_bytes());
        hasher.finalize().into()
    }

    /// Valida transição contra estado atual
    pub fn validate(&self, current: &AuthState) -> Result<(), ValidationError> {
        // Nonce deve ser exatamente +1
        if self.nonce != current.next_nonce() {
            return Err(ValidationError::InvalidNonce {
                expected: current.next_nonce(),
                got: self.nonce,
            });
        }

        // prev_hash deve corresponder
        if self.prev_hash != current.last_hash {
            return Err(ValidationError::InvalidPrevHash);
        }

        // auth_time deve ser mais recente que última atualização
        if current.updated_at > 0 && self.auth_time <= current.updated_at {
            return Err(ValidationError::StaleAuth);
        }

        Ok(())
    }

    /// Aplica transição e retorna novo estado
    pub fn apply(&self) -> AuthState {
        AuthState {
            nonce: self.nonce,
            state: self.new_state,
            last_hash: self.compute_hash(),
            updated_at: self.created_at,
        }
    }
}

/// Calcula chave de autorização
pub fn compute_auth_key(guardian_sub_hash: &[u8; 32], child_id: &str, game_id: &str) -> AuthKey {
    let mut hasher = Sha256::new();
    hasher.update(guardian_sub_hash);
    hasher.update(b":");
    hasher.update(child_id.as_bytes());
    hasher.update(b":");
    hasher.update(game_id.as_bytes());
    hasher.finalize().into()
}

/// Índice de estados em memória (O(1) lookup)
pub struct StateIndex {
    states: RwLock<HashMap<AuthKey, AuthState>>,
}

impl StateIndex {
    pub fn new() -> Self {
        StateIndex {
            states: RwLock::new(HashMap::new()),
        }
    }

    /// Busca estado atual - O(1)
    #[inline]
    pub fn get(&self, key: &AuthKey) -> Option<AuthState> {
        self.states.read().unwrap().get(key).copied()
    }

    /// Busca ou retorna genesis - O(1)
    #[inline]
    pub fn get_or_genesis(&self, key: &AuthKey) -> AuthState {
        self.states
            .read()
            .unwrap()
            .get(key)
            .copied()
            .unwrap_or_else(AuthState::genesis)
    }

    /// Atualiza estado - O(1)
    #[inline]
    pub fn set(&self, key: AuthKey, state: AuthState) {
        self.states.write().unwrap().insert(key, state);
    }

    /// Verifica se ativo - O(1)
    #[inline]
    pub fn is_active(&self, key: &AuthKey) -> bool {
        self.states
            .read()
            .unwrap()
            .get(key)
            .map(|s| s.is_active())
            .unwrap_or(false)
    }

    /// Número de autorizações
    pub fn len(&self) -> usize {
        self.states.read().unwrap().len()
    }

    /// Está vazio?
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for StateIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// Resposta de verificação para o jogo
#[derive(Debug, Clone, serde::Serialize)]
pub struct VerifyResponse {
    pub authorized: bool,
    pub nonce: u64,
    #[serde(with = "hex_serde")]
    pub commitment_hash: [u8; 32],
    pub last_updated: u64,
}

mod hex_serde {
    use serde::{self, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_genesis_state() {
        let state = AuthState::genesis();
        assert_eq!(state.nonce, 0);
        assert_eq!(state.state, STATE_BLOCKED);
        assert!(!state.is_active());
    }

    #[test]
    fn test_state_transition() {
        let guardian_hash = [1u8; 32];
        let key = compute_auth_key(&guardian_hash, "child123", "roblox");

        let current = AuthState::genesis();

        let transition = StateTransition::grant(
            key,
            &current,
            guardian_hash,
            1707840000,
            "test-nonce",
            "silver".to_string(),
            vec!["bank237".to_string()],
            "child123".to_string(),
            "roblox".to_string(),
        );

        assert!(transition.validate(&current).is_ok());

        let new_state = transition.apply();
        assert_eq!(new_state.nonce, 1);
        assert!(new_state.is_active());
    }

    #[test]
    fn test_state_index() {
        let index = StateIndex::new();
        let key = [42u8; 32];

        // Deve retornar genesis se não existe
        let state = index.get_or_genesis(&key);
        assert!(!state.is_active());

        // Atualiza
        let mut new_state = state;
        new_state.state = STATE_ACTIVE;
        new_state.nonce = 1;
        index.set(key, new_state);

        // Agora deve estar ativo
        assert!(index.is_active(&key));
    }
}
