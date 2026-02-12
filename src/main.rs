//! Guardian Gateway - Gateway de Identidade Soberana
//!
//! Sistema de controle parental com integração Gov.br
//!
//! ## Arquitetura
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                     Guardian Gateway                        │
//! ├─────────────────────────────────────────────────────────────┤
//! │                                                             │
//! │  ┌─────────┐    ┌─────────────┐    ┌──────────────┐        │
//! │  │ Gov.br  │───▶│ Auth Service│───▶│ State Index  │        │
//! │  │ (OIDC)  │    │             │    │ (O(1) lookup)│        │
//! │  └─────────┘    └─────────────┘    └──────────────┘        │
//! │       │                │                                    │
//! │       │                ▼                                    │
//! │       │         ┌─────────────┐                            │
//! │       │         │  Audit Box  │                            │
//! │       │         │ (hash chain)│                            │
//! │       │         └─────────────┘                            │
//! │       │                                                     │
//! │       ▼                                                     │
//! │  ┌─────────────────────────────────────────┐               │
//! │  │              API HTTP (Axum)             │               │
//! │  │  POST /auth/start → Inicia autenticação │               │
//! │  │  GET  /auth/callback → Processa Gov.br  │               │
//! │  │  POST /verify → Verifica autorização    │               │
//! │  │  GET  /audit/report → Relatório legal   │               │
//! │  └─────────────────────────────────────────┘               │
//! │                                                             │
//! └─────────────────────────────────────────────────────────────┘
//! ```

use std::sync::Arc;
use tracing::{info, Level};
use tracing_subscriber::FmtSubscriber;

mod api;
mod audit;
mod auth;
mod config;
mod govbr;

use api::{create_router, AppState};
use config::AppConfig;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Carrega .env se existir
    let _ = dotenvy::dotenv();

    // Configura logging
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .with_target(true)
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .finish();

    tracing::subscriber::set_global_default(subscriber)?;

    // Carrega configuração
    let config = AppConfig::from_env();

    info!("🚀 Guardian Gateway v{}", env!("CARGO_PKG_VERSION"));
    info!("📡 Gov.br SSO: {}", config.govbr.sso_base_url);
    info!("🔗 Redirect URI: {}", config.govbr.redirect_uri);

    // Cria estado da aplicação
    let state = Arc::new(AppState::new(config.govbr, "data/audit.jsonl"));

    // Cria router
    let app = create_router(state);

    // Inicia servidor
    let bind_addr = config.server.bind_addr();
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;

    info!("🌐 Servidor rodando em http://{}", bind_addr);
    info!("");
    info!("📋 Endpoints disponíveis:");
    info!("   GET  /health                        → Health check");
    info!("   GET  /stats                         → Estatísticas");
    info!("   POST /auth/start                    → Inicia autorização");
    info!("   GET  /auth/callback                 → Callback Gov.br");
    info!("   POST /verify                        → Verifica autorização");
    info!("   GET  /verify/:hash/:child/:game     → Verifica (GET)");
    info!("   GET  /audit/verify                  → Verifica audit box");
    info!("   GET  /audit/report                  → Relatório legal");
    info!("");

    axum::serve(listener, app).await?;

    Ok(())
}
