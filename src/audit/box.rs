//! Audit Box - Registro Imutável de Transições
//!
//! Armazena todas as transições de estado com:
//! - Encadeamento criptográfico (hash chain)
//! - Dados para não-repúdio
//! - Exportação para disputas judiciais

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use crate::auth::StateTransition;

/// Entrada no Audit Box
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Índice sequencial global
    pub index: u64,

    /// Hash desta entrada
    #[serde(with = "hex_serde")]
    pub hash: [u8; 32],

    /// Hash da entrada anterior
    #[serde(with = "hex_serde")]
    pub prev_hash: [u8; 32],

    /// Timestamp UTC
    pub timestamp: DateTime<Utc>,

    /// Dados da transição
    pub transition: TransitionData,
}

/// Dados da transição (serializáveis)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionData {
    /// Chave de autorização (hex)
    pub auth_key: String,

    /// Nonce da transição
    pub nonce: u64,

    /// Hash do guardian (hex)
    pub guardian_sub_hash: String,

    /// Auth time do Gov.br
    pub auth_time: u64,

    /// Hash do nonce OIDC (hex)
    pub oidc_nonce_hash: String,

    /// Nível da conta
    pub acr: String,

    /// Métodos de autenticação
    pub amr: Vec<String>,

    /// Novo estado (0 = blocked, 1 = active)
    pub new_state: u8,

    /// ID do menor
    pub child_id: String,

    /// ID do jogo
    pub game_id: String,

    /// Timestamp de criação da transição
    pub created_at: u64,

    /// Hash da transição original
    pub transition_hash: String,
}

impl From<&StateTransition> for TransitionData {
    fn from(t: &StateTransition) -> Self {
        TransitionData {
            auth_key: hex::encode(t.key),
            nonce: t.nonce,
            guardian_sub_hash: hex::encode(t.guardian_sub_hash),
            auth_time: t.auth_time,
            oidc_nonce_hash: hex::encode(t.oidc_nonce_hash),
            acr: t.acr.clone(),
            amr: t.amr.clone(),
            new_state: t.new_state,
            child_id: t.child_id.clone(),
            game_id: t.game_id.clone(),
            created_at: t.created_at,
            transition_hash: hex::encode(t.compute_hash()),
        }
    }
}

impl AuditEntry {
    /// Calcula hash da entrada
    fn compute_hash(index: u64, prev_hash: &[u8; 32], timestamp: &DateTime<Utc>, data: &TransitionData) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&index.to_le_bytes());
        hasher.update(prev_hash);
        hasher.update(timestamp.to_rfc3339().as_bytes());
        hasher.update(serde_json::to_string(data).unwrap_or_default().as_bytes());
        hasher.finalize().into()
    }

    /// Cria nova entrada
    pub fn new(index: u64, prev_hash: [u8; 32], transition: &StateTransition) -> Self {
        let timestamp = Utc::now();
        let data = TransitionData::from(transition);
        let hash = Self::compute_hash(index, &prev_hash, &timestamp, &data);

        AuditEntry {
            index,
            hash,
            prev_hash,
            timestamp,
            transition: data,
        }
    }

    /// Verifica integridade da entrada
    pub fn verify(&self) -> bool {
        let computed = Self::compute_hash(
            self.index,
            &self.prev_hash,
            &self.timestamp,
            &self.transition,
        );
        computed == self.hash
    }
}

/// Audit Box - armazena registros imutáveis
pub struct AuditBox {
    /// Caminho do arquivo de log
    path: PathBuf,

    /// Último hash (para encadeamento)
    last_hash: Mutex<[u8; 32]>,

    /// Último índice
    last_index: Mutex<u64>,
}

impl AuditBox {
    /// Cria ou abre Audit Box
    pub fn open(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();

        // Cria diretório se não existir
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Lê último estado do arquivo
        let (last_hash, last_index) = if path.exists() {
            Self::read_last_entry(&path)?
        } else {
            ([0u8; 32], 0)
        };

        Ok(AuditBox {
            path,
            last_hash: Mutex::new(last_hash),
            last_index: Mutex::new(last_index),
        })
    }

    /// Lê última entrada do arquivo
    fn read_last_entry(path: &PathBuf) -> std::io::Result<([u8; 32], u64)> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);

        let mut last_hash = [0u8; 32];
        let mut last_index = 0u64;

        for line in reader.lines() {
            if let Ok(line) = line {
                if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                    last_hash = entry.hash;
                    last_index = entry.index;
                }
            }
        }

        Ok((last_hash, last_index))
    }

    /// Registra transição no Audit Box
    pub fn record(&self, transition: &StateTransition) -> std::io::Result<AuditEntry> {
        let mut last_hash = self.last_hash.lock().unwrap();
        let mut last_index = self.last_index.lock().unwrap();

        // Cria entrada
        let entry = AuditEntry::new(*last_index + 1, *last_hash, transition);

        // Serializa para JSON Lines
        let json = serde_json::to_string(&entry)?;

        // Append ao arquivo
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;

        writeln!(file, "{}", json)?;
        file.sync_all()?;

        // Atualiza estado
        *last_hash = entry.hash;
        *last_index = entry.index;

        Ok(entry)
    }

    /// Verifica integridade de toda a cadeia
    pub fn verify_chain(&self) -> std::io::Result<VerifyResult> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);

        let mut prev_hash = [0u8; 32];
        let mut count = 0u64;
        let mut errors = Vec::new();

        for (line_num, line) in reader.lines().enumerate() {
            let line = line?;
            match serde_json::from_str::<AuditEntry>(&line) {
                Ok(entry) => {
                    // Verifica hash próprio
                    if !entry.verify() {
                        errors.push(format!("Linha {}: hash inválido", line_num + 1));
                    }

                    // Verifica encadeamento
                    if entry.prev_hash != prev_hash {
                        errors.push(format!("Linha {}: encadeamento quebrado", line_num + 1));
                    }

                    prev_hash = entry.hash;
                    count += 1;
                }
                Err(e) => {
                    errors.push(format!("Linha {}: erro de parse: {}", line_num + 1, e));
                }
            }
        }

        Ok(VerifyResult {
            valid: errors.is_empty(),
            entries_count: count,
            errors,
        })
    }

    /// Exporta entradas para um período
    pub fn export_range(
        &self,
        start: Option<DateTime<Utc>>,
        end: Option<DateTime<Utc>>,
    ) -> std::io::Result<Vec<AuditEntry>> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);

        let mut entries = Vec::new();

        for line in reader.lines() {
            let line = line?;
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                let in_range = match (start, end) {
                    (Some(s), Some(e)) => entry.timestamp >= s && entry.timestamp <= e,
                    (Some(s), None) => entry.timestamp >= s,
                    (None, Some(e)) => entry.timestamp <= e,
                    (None, None) => true,
                };

                if in_range {
                    entries.push(entry);
                }
            }
        }

        Ok(entries)
    }

    /// Busca entradas por guardian
    pub fn find_by_guardian(&self, guardian_hash: &str) -> std::io::Result<Vec<AuditEntry>> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);

        let mut entries = Vec::new();

        for line in reader.lines() {
            let line = line?;
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                if entry.transition.guardian_sub_hash == guardian_hash {
                    entries.push(entry);
                }
            }
        }

        Ok(entries)
    }

    /// Busca entradas por child_id
    pub fn find_by_child(&self, child_id: &str) -> std::io::Result<Vec<AuditEntry>> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);

        let mut entries = Vec::new();

        for line in reader.lines() {
            let line = line?;
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                if entry.transition.child_id == child_id {
                    entries.push(entry);
                }
            }
        }

        Ok(entries)
    }

    /// Gera relatório para disputa judicial
    pub fn generate_legal_report(
        &self,
        guardian_hash: &str,
        child_id: &str,
        game_id: &str,
    ) -> std::io::Result<LegalReport> {
        let file = File::open(&self.path)?;
        let reader = BufReader::new(file);

        let mut entries = Vec::new();

        for line in reader.lines() {
            let line = line?;
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                if entry.transition.guardian_sub_hash == guardian_hash
                    && entry.transition.child_id == child_id
                    && entry.transition.game_id == game_id
                {
                    entries.push(entry);
                }
            }
        }

        // Calcula hash do relatório
        let mut hasher = Sha256::new();
        for entry in &entries {
            hasher.update(&entry.hash);
        }
        let report_hash: [u8; 32] = hasher.finalize().into();

        Ok(LegalReport {
            generated_at: Utc::now(),
            guardian_sub_hash: guardian_hash.to_string(),
            child_id: child_id.to_string(),
            game_id: game_id.to_string(),
            entries,
            report_hash: hex::encode(report_hash),
        })
    }

    /// Número de entradas
    pub fn count(&self) -> u64 {
        *self.last_index.lock().unwrap()
    }
}

/// Resultado da verificação
#[derive(Debug, Serialize)]
pub struct VerifyResult {
    pub valid: bool,
    pub entries_count: u64,
    pub errors: Vec<String>,
}

/// Relatório para disputa judicial
#[derive(Debug, Serialize)]
pub struct LegalReport {
    pub generated_at: DateTime<Utc>,
    pub guardian_sub_hash: String,
    pub child_id: String,
    pub game_id: String,
    pub entries: Vec<AuditEntry>,
    pub report_hash: String,
}

mod hex_serde {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = hex::decode(s).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("invalid hash length"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthState, StateTransition};
    use tempfile::tempdir;

    fn mock_transition() -> StateTransition {
        StateTransition::grant(
            [1u8; 32],
            &AuthState::genesis(),
            [2u8; 32],
            1707840000,
            "test-nonce",
            "silver".to_string(),
            vec!["bank237".to_string()],
            "child123".to_string(),
            "roblox".to_string(),
        )
    }

    #[test]
    fn test_audit_entry() {
        let transition = mock_transition();
        let entry = AuditEntry::new(1, [0u8; 32], &transition);

        assert_eq!(entry.index, 1);
        assert!(entry.verify());
    }

    #[test]
    fn test_audit_box() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");

        let audit = AuditBox::open(&path).unwrap();

        // Registra algumas transições
        let t1 = mock_transition();
        let e1 = audit.record(&t1).unwrap();
        assert_eq!(e1.index, 1);

        let t2 = mock_transition();
        let e2 = audit.record(&t2).unwrap();
        assert_eq!(e2.index, 2);
        assert_eq!(e2.prev_hash, e1.hash);

        // Verifica cadeia
        let result = audit.verify_chain().unwrap();
        assert!(result.valid);
        assert_eq!(result.entries_count, 2);
    }
}
