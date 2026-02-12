//! Configuração do Guardian Gateway

use std::env;

/// Configuração do ambiente Gov.br
#[derive(Debug, Clone)]
pub struct GovBrConfig {
    /// Client ID da aplicação
    pub client_id: String,
    /// Client Secret da aplicação
    pub client_secret: String,
    /// URL base do SSO (staging ou produção)
    pub sso_base_url: String,
    /// URL base da API
    pub api_base_url: String,
    /// URI de redirecionamento após autenticação
    pub redirect_uri: String,
    /// Escopos solicitados
    pub scopes: String,
}

impl GovBrConfig {
    /// Carrega configuração do ambiente (staging por padrão)
    pub fn from_env() -> Self {
        let is_production = env::var("GOVBR_ENV")
            .map(|v| v == "production")
            .unwrap_or(false);

        let (sso_base, api_base) = if is_production {
            (
                "https://sso.acesso.gov.br".to_string(),
                "https://api.acesso.gov.br".to_string(),
            )
        } else {
            (
                "https://sso.staging.acesso.gov.br".to_string(),
                "https://api.staging.acesso.gov.br".to_string(),
            )
        };

        Self {
            client_id: env::var("GOVBR_CLIENT_ID")
                .unwrap_or_else(|_| "test-client".to_string()),
            client_secret: env::var("GOVBR_CLIENT_SECRET")
                .unwrap_or_else(|_| "test-secret".to_string()),
            sso_base_url: sso_base,
            api_base_url: api_base,
            redirect_uri: env::var("GOVBR_REDIRECT_URI")
                .unwrap_or_else(|_| "http://localhost:3000/callback".to_string()),
            scopes: "openid profile govbr_confiabilidades_idtoken".to_string(),
        }
    }

    /// URL do endpoint de autorização
    pub fn authorize_url(&self) -> String {
        format!("{}/authorize", self.sso_base_url)
    }

    /// URL do endpoint de token
    pub fn token_url(&self) -> String {
        format!("{}/token", self.sso_base_url)
    }

    /// URL do endpoint de userinfo
    pub fn userinfo_url(&self) -> String {
        format!("{}/userinfo", self.sso_base_url)
    }

    /// URL do endpoint JWK
    pub fn jwk_url(&self) -> String {
        format!("{}/jwk", self.sso_base_url)
    }

    /// URL do endpoint de logout
    pub fn logout_url(&self) -> String {
        format!("{}/logout", self.sso_base_url)
    }
}

/// Configuração do servidor
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

impl ServerConfig {
    pub fn from_env() -> Self {
        Self {
            host: env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            port: env::var("PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(3000),
        }
    }

    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Configuração completa da aplicação
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub govbr: GovBrConfig,
    pub server: ServerConfig,
}

impl AppConfig {
    pub fn from_env() -> Self {
        Self {
            govbr: GovBrConfig::from_env(),
            server: ServerConfig::from_env(),
        }
    }
}
