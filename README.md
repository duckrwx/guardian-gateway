# 🛡️ Guardian Gateway

**Gateway de Identidade Soberana** - Sistema de controle parental com integração Gov.br

## 📋 Visão Geral

O Guardian Gateway permite que adultos responsáveis (>18 anos, conta Gov.br Prata/Ouro) autorizem menores a acessar jogos, apostas e plataformas digitais, com:

- ✅ **Autenticação Gov.br** via OIDC (OpenID Connect)
- ✅ **State Machine** com lookup O(1) e estado binário
- ✅ **Audit Box** com hash chain para não-repúdio
- ✅ **API REST** para integração com jogos/plataformas

## 🏗️ Arquitetura

```
┌─────────────────────────────────────────────────────────────────┐
│                     Guardian Gateway                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────┐    ┌─────────────┐    ┌──────────────┐            │
│  │ Gov.br  │───▶│ Auth Service│───▶│ State Index  │            │
│  │ (OIDC)  │    │             │    │ (O(1) lookup)│            │
│  └─────────┘    └─────────────┘    └──────────────┘            │
│       │                │                                        │
│       │                ▼                                        │
│       │         ┌─────────────┐                                │
│       │         │  Audit Box  │                                │
│       │         │ (hash chain)│                                │
│       │         └─────────────┘                                │
│       │                                                         │
│       ▼                                                         │
│  ┌─────────────────────────────────────────┐                   │
│  │              API HTTP (Axum)             │                   │
│  └─────────────────────────────────────────┘                   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### 1. Configuração

```bash
cp .env.example .env
# Edite .env com suas credenciais Gov.br
```

### 2. Compilar e Executar

```bash
cargo build --release
cargo run
```

### 3. Testar

```bash
# Health check
curl http://localhost:3000/health

# Estatísticas
curl http://localhost:3000/stats

# Iniciar autorização
curl -X POST http://localhost:3000/auth/start \
  -H "Content-Type: application/json" \
  -d '{"child_id": "filho1", "game_id": "roblox"}'
```

## 📡 API Endpoints

### Autenticação

#### `POST /auth/start`

Inicia fluxo de autorização com Gov.br.

**Request:**
```json
{
  "child_id": "identificador-do-menor",
  "game_id": "identificador-do-jogo",
  "action": "grant"  // ou "revoke"
}
```

**Response:**
```json
{
  "redirect_url": "https://sso.staging.acesso.gov.br/authorize?...",
  "session_id": "abc123..."
}
```

#### `GET /auth/callback`

Callback do Gov.br após autenticação. Parâmetros via query string.

### Verificação

#### `POST /verify`

Verifica se uma autorização está ativa.

**Request:**
```json
{
  "guardian_hash": "hex-encoded-32-bytes",
  "child_id": "filho1",
  "game_id": "roblox"
}
```

**Response:**
```json
{
  "authorized": true,
  "nonce": 1,
  "commitment_hash": "abc123...",
  "last_updated": 1707840000
}
```

#### `GET /verify/:guardian_hash/:child_id/:game_id`

Versão GET para testes rápidos.

### Auditoria

#### `GET /audit/verify`

Verifica integridade do Audit Box.

**Response:**
```json
{
  "valid": true,
  "entries_count": 42,
  "errors": []
}
```

#### `GET /audit/report`

Gera relatório para disputa judicial.

**Query params:**
- `guardian_hash`: Hash do responsável
- `child_id`: ID do menor
- `game_id`: ID do jogo

## 🔐 Integração Gov.br

### Ambientes

| Ambiente | Base URL | Requisito |
|----------|----------|-----------|
| **Staging** | `https://sso.staging.acesso.gov.br` | Credenciais de teste |
| **Produção** | `https://sso.acesso.gov.br` | Domínio gov.br |

### Solicitar Credenciais de Staging

1. Acesse: https://acesso.gov.br/roteiro-tecnico/solicitacaocredencialprocesso.html
2. Preencha o formulário de integração
3. Prazo: ~3 dias úteis

### Fluxo OIDC

```
┌──────────┐     ┌──────────────┐     ┌─────────┐
│ Frontend │     │   Gateway    │     │  Gov.br │
└────┬─────┘     └──────┬───────┘     └────┬────┘
     │                  │                   │
     │ POST /auth/start │                   │
     │─────────────────▶│                   │
     │                  │                   │
     │ redirect_url     │                   │
     │◀─────────────────│                   │
     │                  │                   │
     │──────────────────────────────────────▶
     │            Usuário autentica         │
     │◀──────────────────────────────────────
     │                  │                   │
     │ /callback?code=  │                   │
     │─────────────────▶│                   │
     │                  │ Token exchange    │
     │                  │──────────────────▶│
     │                  │◀──────────────────│
     │                  │                   │
     │  authorization   │                   │
     │◀─────────────────│                   │
     │                  │                   │
```

## 📊 State Machine

### Estado Binário

- `0` = BLOCKED (não autorizado)
- `1` = ACTIVE (autorizado)

### Estrutura (49 bytes)

```rust
struct AuthState {
    nonce: u64,           // 8 bytes - sequência
    state: u8,            // 1 byte - 0 ou 1
    last_hash: [u8; 32],  // 32 bytes - encadeamento
    updated_at: u64,      // 8 bytes - timestamp
}
```

### Chave de Autorização

```
Key = SHA256(guardian_sub_hash || ":" || child_id || ":" || game_id)
```

## 📦 Audit Box

Registro imutável em JSON Lines com hash chain.

### Formato de Entrada

```json
{
  "index": 1,
  "hash": "abc123...",
  "prev_hash": "000000...",
  "timestamp": "2024-02-13T10:00:00Z",
  "transition": {
    "auth_key": "...",
    "nonce": 1,
    "guardian_sub_hash": "...",
    "auth_time": 1707840000,
    "acr": "silver",
    "new_state": 1,
    "child_id": "filho1",
    "game_id": "roblox"
  }
}
```

### Verificação de Integridade

```bash
curl http://localhost:3000/audit/verify
```

## 🧪 Testes

```bash
# Todos os testes
cargo test

# Testes com output
cargo test -- --nocapture

# Apenas um módulo
cargo test auth::
```

## 🔧 Configuração

| Variável | Descrição | Default |
|----------|-----------|---------|
| `GOVBR_ENV` | Ambiente (staging/production) | staging |
| `GOVBR_CLIENT_ID` | Client ID do Gov.br | - |
| `GOVBR_CLIENT_SECRET` | Client Secret | - |
| `GOVBR_REDIRECT_URI` | URI de callback | http://localhost:3000/auth/callback |
| `HOST` | IP do servidor | 0.0.0.0 |
| `PORT` | Porta | 3000 |

## 📄 Licença

MIT License

## 👥 Contribuição

1. Fork o projeto
2. Crie sua feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit suas mudanças (`git commit -m 'Add some AmazingFeature'`)
4. Push para a branch (`git push origin feature/AmazingFeature`)
5. Abra um Pull Request
