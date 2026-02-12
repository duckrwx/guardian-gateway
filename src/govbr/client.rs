//! Cliente OIDC para integração com Gov.br
//!
//! Implementa o fluxo Authorization Code com PKCE conforme
//! documentação do Login Único Gov.br.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::Rng;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::GovBrConfig;

/// Erros do cliente OIDC
#[derive(Error, Debug)]
pub enum OidcError {
    #[error("Erro de requisição HTTP: {0}")]
    HttpError(#[from] reqwest::Error),

    #[error("Erro ao decodificar JSON: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("State inválido - possível ataque CSRF")]
    InvalidState,

    #[error("Nonce inválido - possível ataque de replay")]
    InvalidNonce,

    #[error("Token expirado")]
    TokenExpired,

    #[error("Erro na validação do token: {0}")]
    TokenValidationError(String),

    #[error("Nível de conta insuficiente: esperado {expected}, recebido {received}")]
    InsufficientLevel { expected: String, received: String },
}

/// Parâmetros PKCE para proteção do fluxo
#[derive(Debug, Clone)]
pub struct PkceParams {
    /// Verificador original (43-128 caracteres)
    pub code_verifier: String,
    /// Challenge = BASE64URL(SHA256(verifier))
    pub code_challenge: String,
}

impl PkceParams {
    /// Gera novos parâmetros PKCE
    pub fn generate() -> Self {
        // Gera verifier aleatório de 64 caracteres
        let code_verifier: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(64)
            .map(char::from)
            .collect();

        // Calcula challenge
        let mut hasher = Sha256::new();
        hasher.update(code_verifier.as_bytes());
        let hash = hasher.finalize();
        let code_challenge = URL_SAFE_NO_PAD.encode(hash);

        Self {
            code_verifier,
            code_challenge,
        }
    }
}

/// Sessão de autorização (armazenada temporariamente)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    /// State para proteção CSRF
    pub state: String,
    /// Nonce para proteção de replay
    pub nonce: String,
    /// PKCE verifier
    pub code_verifier: String,
    /// Timestamp de criação
    pub created_at: i64,
    /// Contexto adicional (child_id, game_id, etc)
    pub context: AuthContext,
}

/// Contexto da autorização
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub child_id: String,
    pub game_id: String,
    pub action: String, // "grant" ou "revoke"
}

impl AuthSession {
    /// Cria nova sessão de autorização
    pub fn new(context: AuthContext) -> Self {
        let pkce = PkceParams::generate();

        Self {
            state: generate_random_string(32),
            nonce: generate_random_string(32),
            code_verifier: pkce.code_verifier,
            created_at: chrono::Utc::now().timestamp(),
            context,
        }
    }

    /// Retorna o code_challenge para o authorize
    pub fn code_challenge(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.code_verifier.as_bytes());
        let hash = hasher.finalize();
        URL_SAFE_NO_PAD.encode(hash)
    }

    /// Verifica se a sessão expirou (5 minutos)
    pub fn is_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        now - self.created_at > 300
    }
}

/// Resposta do endpoint /token
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub id_token: String,
    #[serde(default)]
    pub scope: String,
}

/// Claims do ID Token decodificado
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// CPF do usuário
    pub sub: String,

    /// Nome completo
    #[serde(default)]
    pub name: Option<String>,

    /// Nome social (se houver)
    #[serde(default)]
    pub social_name: Option<String>,

    /// Timestamp da autenticação
    pub auth_time: i64,

    /// Nonce que enviamos
    pub nonce: String,

    /// Métodos de autenticação usados
    #[serde(default)]
    pub amr: Vec<String>,

    /// Informações de confiabilidade
    #[serde(default)]
    pub reliability_info: Option<ReliabilityInfo>,

    /// Email
    #[serde(default)]
    pub email: Option<String>,

    /// Email verificado
    #[serde(default)]
    pub email_verified: Option<bool>,

    /// Telefone
    #[serde(default)]
    pub phone_number: Option<String>,

    /// Telefone verificado
    #[serde(default)]
    pub phone_number_verified: Option<bool>,

    /// Emissor
    pub iss: String,

    /// Audiência (client_id)
    pub aud: String,

    /// Expiração
    pub exp: i64,

    /// Emitido em
    pub iat: i64,
}

/// Informações de confiabilidade da conta
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReliabilityInfo {
    /// Nível: "bronze", "silver" ou "gold"
    pub level: String,

    /// Lista de selos
    #[serde(default)]
    pub reliabilities: Vec<Reliability>,
}

/// Selo de confiabilidade individual
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reliability {
    pub id: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
}

/// Dados do usuário autenticado (processados)
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedUser {
    /// Hash do CPF (não armazenamos CPF diretamente)
    pub sub_hash: [u8; 32],

    /// Nome (para Audit Box, será criptografado)
    pub name: Option<String>,

    /// Timestamp da autenticação no Gov.br
    pub auth_time: i64,

    /// Nonce que enviamos
    pub nonce: String,

    /// Nível da conta
    pub level: String,

    /// Métodos de autenticação
    pub amr: Vec<String>,

    /// Selos de confiabilidade
    pub reliability_ids: Vec<String>,
}

impl AuthenticatedUser {
    /// Cria a partir dos claims do ID Token
    pub fn from_claims(claims: &IdTokenClaims) -> Self {
        // Hash do CPF
        let mut hasher = Sha256::new();
        hasher.update(claims.sub.as_bytes());
        let sub_hash: [u8; 32] = hasher.finalize().into();

        // Extrai nível e selos
        let (level, reliability_ids) = match &claims.reliability_info {
            Some(info) => (
                info.level.clone(),
                info.reliabilities.iter().map(|r| r.id.clone()).collect(),
            ),
            None => ("bronze".to_string(), vec![]),
        };

        Self {
            sub_hash,
            name: claims.name.clone().or(claims.social_name.clone()),
            auth_time: claims.auth_time,
            nonce: claims.nonce.clone(),
            level,
            amr: claims.amr.clone(),
            reliability_ids,
        }
    }

    /// Verifica se atende nível mínimo
    pub fn meets_level(&self, min_level: &str) -> bool {
        let level_order = |l: &str| match l.to_lowercase().as_str() {
            "gold" | "ouro" => 3,
            "silver" | "prata" => 2,
            "bronze" => 1,
            _ => 0,
        };

        level_order(&self.level) >= level_order(min_level)
    }
}

/// Cliente OIDC para Gov.br
pub struct GovBrClient {
    config: GovBrConfig,
    http: Client,
}

impl GovBrClient {
    /// Cria novo cliente
    pub fn new(config: GovBrConfig) -> Self {
        Self {
            config,
            http: Client::new(),
        }
    }

    /// Gera URL de autorização
    pub fn build_authorize_url(&self, session: &AuthSession) -> String {
        let params = [
            ("response_type", "code"),
            ("client_id", &self.config.client_id),
            ("scope", &self.config.scopes),
            ("redirect_uri", &self.config.redirect_uri),
            ("nonce", &session.nonce),
            ("state", &session.state),
            ("code_challenge", &session.code_challenge()),
            ("code_challenge_method", "S256"),
        ];

        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        format!("{}?{}", self.config.authorize_url(), query)
    }

    /// Troca o code por tokens
    pub async fn exchange_code(
        &self,
        code: &str,
        session: &AuthSession,
    ) -> Result<TokenResponse, OidcError> {
        let auth_header = format!(
            "Basic {}",
            URL_SAFE_NO_PAD.encode(format!("{}:{}", self.config.client_id, self.config.client_secret))
        );

        let params = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.config.redirect_uri),
            ("code_verifier", &session.code_verifier),
        ];

        let response = self
            .http
            .post(&self.config.token_url())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Authorization", auth_header)
            .form(&params)
            .send()
            .await?;

        let token_response: TokenResponse = response.json().await?;
        Ok(token_response)
    }

    /// Decodifica e valida o ID Token (simplificado - em produção usar JWK)
    pub fn decode_id_token(&self, id_token: &str) -> Result<IdTokenClaims, OidcError> {
        // Divide o token JWT
        let parts: Vec<&str> = id_token.split('.').collect();
        if parts.len() != 3 {
            return Err(OidcError::TokenValidationError(
                "Token JWT mal formado".to_string(),
            ));
        }

        // Decodifica o payload (parte 1)
        let payload = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| OidcError::TokenValidationError(e.to_string()))?;

        let claims: IdTokenClaims = serde_json::from_slice(&payload)?;

        // Valida expiração
        let now = chrono::Utc::now().timestamp();
        if claims.exp < now {
            return Err(OidcError::TokenExpired);
        }

        // Valida audience
        if claims.aud != self.config.client_id {
            return Err(OidcError::TokenValidationError(
                "Audience inválida".to_string(),
            ));
        }

        Ok(claims)
    }

    /// Processa callback completo
    pub async fn process_callback(
        &self,
        code: &str,
        state: &str,
        session: &AuthSession,
    ) -> Result<AuthenticatedUser, OidcError> {
        // Valida state
        if state != session.state {
            return Err(OidcError::InvalidState);
        }

        // Verifica expiração da sessão
        if session.is_expired() {
            return Err(OidcError::TokenExpired);
        }

        // Troca code por tokens
        let tokens = self.exchange_code(code, session).await?;

        // Decodifica ID Token
        let claims = self.decode_id_token(&tokens.id_token)?;

        // Valida nonce
        if claims.nonce != session.nonce {
            return Err(OidcError::InvalidNonce);
        }

        // Cria usuário autenticado
        let user = AuthenticatedUser::from_claims(&claims);

        Ok(user)
    }

    /// URL de logout
    pub fn logout_url(&self, post_logout_redirect_uri: &str) -> String {
        format!(
            "{}?post_logout_redirect_uri={}",
            self.config.logout_url(),
            urlencoding::encode(post_logout_redirect_uri)
        )
    }
}

/// Gera string aleatória
fn generate_random_string(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

// Adiciona urlencoding
mod urlencoding {
    pub fn encode(s: &str) -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pkce_generation() {
        let pkce = PkceParams::generate();
        assert!(pkce.code_verifier.len() >= 43);
        assert!(!pkce.code_challenge.is_empty());
    }

    #[test]
    fn test_auth_session() {
        let ctx = AuthContext {
            child_id: "child123".to_string(),
            game_id: "roblox".to_string(),
            action: "grant".to_string(),
        };
        let session = AuthSession::new(ctx);

        assert!(!session.state.is_empty());
        assert!(!session.nonce.is_empty());
        assert!(!session.is_expired());
    }

    #[test]
    fn test_level_comparison() {
        let user = AuthenticatedUser {
            sub_hash: [0u8; 32],
            name: None,
            auth_time: 0,
            nonce: String::new(),
            level: "silver".to_string(),
            amr: vec![],
            reliability_ids: vec![],
        };

        assert!(user.meets_level("bronze"));
        assert!(user.meets_level("silver"));
        assert!(!user.meets_level("gold"));
    }
}
