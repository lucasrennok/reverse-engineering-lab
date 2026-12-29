//! Tudo o que fica salvo em disco: preferências, trabalho por amostra e registro de eventos.
//!
//! ```text
//! dados/
//!   settings.json
//!   logs.jsonl, logs.txt, logs_<dia>_<mês>_<ano>_<hora>_<minuto>.txt
//!   samples/<sha256>/project.json     nomes, comentários, anotações e alterações
//!   samples/<sha256>/{ghidra,jadx,apktool,ilspy,python,itens}/   saída das ferramentas
//! ```

use crate::error::{AppError, Result};
use crate::settings::Settings;
use jiff::Zoned;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EVENTS: usize = 500;
/// Tamanho em que logs.txt é arquivado com a data no nome e recomeça.
const MAX_LOG: u64 = 2 * 1024 * 1024;
/// Quantos registros arquivados ficam; os mais antigos são apagados.
const MAX_ARCHIVES: usize = 10;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Parent {
    pub name: String,
    pub path: String,
    pub entry: String,
}

/// O que a pessoa produziu sobre uma amostra. As chaves são endereços em texto ("0x401000").
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Project {
    pub sha256: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub opened_at: u64,
    pub notes: String,
    pub names: BTreeMap<String, String>,
    pub comments: BTreeMap<String, String>,
    pub marks: BTreeSet<String>,
    /// Funções cuja sugestão de nome foi recusada.
    pub refused: BTreeSet<String>,
    /// Posição no arquivo → (byte original, byte novo).
    pub patches: BTreeMap<u64, (u8, u8)>,
    pub parent: Option<Parent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Event {
    pub id: u64,
    pub time: u64,
    /// "erro", "aviso" ou "info".
    pub level: String,
    pub sample: String,
    #[serde(flatten)]
    pub error: AppError,
    /// Vezes seguidas que o mesmo evento aconteceu.
    pub count: u32,
}

pub struct Store {
    pub dir: PathBuf,
    events: Mutex<Vec<Event>>,
}

impl Store {
    pub fn open(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(dir.join("samples"));
        let events = fs::read_to_string(dir.join("logs.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        Self { dir, events: Mutex::new(events) }
    }

    pub fn sample_dir(&self, sha256: &str) -> PathBuf {
        self.dir.join("samples").join(sha256)
    }

    pub fn settings(&self) -> Settings {
        read_json::<Settings>(&self.dir.join("settings.json")).unwrap_or_default().sanitized()
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        write_json(&self.dir.join("settings.json"), settings, "Configurações")
    }

    pub fn project(&self, sha256: &str) -> Project {
        read_json(&self.sample_dir(sha256).join("project.json")).unwrap_or_default()
    }

    pub fn save_project(&self, project: &Project) -> Result<()> {
        write_json(&self.sample_dir(&project.sha256).join("project.json"), project, "Salvar análise")
    }

    pub fn projects(&self) -> Vec<Project> {
        let mut list: Vec<Project> = fs::read_dir(self.dir.join("samples"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| read_json(&entry.path().join("project.json")))
            .collect();
        list.sort_by_key(|p| std::cmp::Reverse(p.opened_at));
        list
    }

    /// Apaga o trabalho salvo de uma amostra. Nunca toca no arquivo original.
    pub fn forget(&self, sha256: &str) -> Result<()> {
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::new("Histórico", "Identificador de amostra inválido"));
        }
        remove_dir(&self.sample_dir(sha256))
    }

    pub fn log(&self, level: &str, sample: &str, error: AppError) {
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let time = now();
        let path = self.dir.join("logs.txt");
        if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG) {
            self.archive_log(&path);
        }
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
            let when = Zoned::now().strftime("%d/%m/%Y %H:%M:%S");
            let _ = writeln!(file, "[{when}] {} {error}", level.to_uppercase());
        }
        match events.last_mut() {
            Some(last)
                if last.level == level && last.error.message == error.message && last.error.detail == error.detail =>
            {
                last.count += 1;
                last.time = time;
            }
            _ => {
                let id = events.last().map_or(1, |e| e.id + 1);
                events.push(Event { id, time, level: level.into(), sample: sample.into(), error, count: 1 });
            }
        }
        let excess = events.len().saturating_sub(MAX_EVENTS);
        events.drain(..excess);
        self.save_events(&events);
    }

    fn archive_log(&self, path: &Path) {
        let name = Zoned::now().strftime("logs_%d_%m_%Y_%H_%M").to_string();
        // Dois no mesmo minuto: o segundo ganha um número em vez de apagar o primeiro.
        let free = (1..)
            .map(|n| self.dir.join(if n == 1 { format!("{name}.txt") } else { format!("{name}_{n}.txt") }))
            .find(|path| !path.exists());
        if let Some(free) = free {
            let _ = fs::rename(path, free);
        }
        for old in self.archives().iter().rev().skip(MAX_ARCHIVES) {
            let _ = fs::remove_file(old);
        }
    }

    /// Registros arquivados, do mais antigo ao mais novo.
    fn archives(&self) -> Vec<PathBuf> {
        let mut list: Vec<(SystemTime, PathBuf)> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                name.starts_with("logs_") && name.ends_with(".txt")
            })
            .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
            .collect();
        list.sort();
        list.into_iter().map(|(_, path)| path).collect()
    }

    pub fn events(&self) -> Vec<Event> {
        let events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        events.iter().rev().cloned().collect()
    }

    /// Sem `id`, limpa tudo.
    pub fn clear_events(&self, id: Option<u64>) {
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        match id {
            Some(id) => events.retain(|e| e.id != id),
            None => {
                events.clear();
                let _ = fs::remove_file(self.dir.join("logs.txt"));
                for path in self.archives() {
                    let _ = fs::remove_file(path);
                }
            }
        }
        self.save_events(&events);
    }

    fn save_events(&self, events: &[Event]) {
        let text: String =
            events.iter().filter_map(|e| serde_json::to_string(e).ok()).map(|line| line + "\n").collect();
        let _ = fs::write(self.dir.join("logs.jsonl"), text);
    }
}

/// Um arquivo ilegível é guardado ao lado, para o próximo salvamento não apagar o que havia nele.
fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let value = serde_json::from_slice(&fs::read(path).ok()?).ok();
    if value.is_none() {
        let _ = fs::copy(path, path.with_extension("ilegivel.json"));
    }
    value
}

/// Grava em um arquivo temporário e troca, para uma queda de energia não corromper os dados.
fn write_json<T: Serialize>(path: &Path, value: &T, area: &str) -> Result<()> {
    let fail = |error: &dyn std::fmt::Display| {
        AppError::new(area, "Não foi possível salvar no disco")
            .detail(format!("{}: {error}", path.display()))
            .hint("Confira o espaço livre e a permissão da pasta de dados do app.")
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| fail(&e))?;
    }
    let text = serde_json::to_vec_pretty(value).map_err(|e| fail(&e))?;
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, text).map_err(|e| fail(&e))?;
    fs::rename(&temporary, path).map_err(|e| fail(&e))
}

pub fn remove_dir(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(AppError::new("Limpeza", "Não foi possível apagar a pasta")
                .detail(format!("{}: {error}", path.display()))
                .hint("Feche programas que estejam usando esses arquivos e tente de novo."))
        }
        _ => Ok(()),
    }
}

pub fn dir_size(path: &Path) -> u64 {
    fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => dir_size(&entry.path()),
            Ok(kind) if kind.is_file() => entry.metadata().map_or(0, |m| m.len()),
            _ => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("sentinel-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Store::open(dir)
    }

    #[test]
    fn registro_cheio_e_arquivado_com_a_data_sem_apagar_os_anteriores() {
        let store = store("registro");
        let fill = || {
            fs::write(store.dir.join("logs.txt"), vec![b'x'; MAX_LOG as usize + 1]).unwrap();
            store.log("erro", "", AppError::new("Teste", "novo"));
        };
        fill();
        fill();
        assert!(fs::read_to_string(store.dir.join("logs.txt")).unwrap().len() < 200);
        let archives = store.archives();
        assert_eq!(archives.len(), 2, "{archives:?}");
        let year = Zoned::now().strftime("_%Y_").to_string();
        assert!(archives.iter().all(|path| path.to_string_lossy().contains(&year)));
        (0..MAX_ARCHIVES).for_each(|_| fill());
        assert_eq!(store.archives().len(), MAX_ARCHIVES);
        store.clear_events(None);
        assert!(store.archives().is_empty());
        fs::remove_dir_all(&store.dir).unwrap();
    }

    #[test]
    fn projeto_ilegivel_e_guardado_antes_de_ser_substituido() {
        let store = store("ilegivel");
        let dir = store.sample_dir("abc");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("project.json"), "{\"notes\": \"meu trab").unwrap();
        store.save_project(&Project { sha256: "abc".into(), ..store.project("abc") }).unwrap();
        assert!(fs::read_to_string(dir.join("project.ilegivel.json")).unwrap().contains("meu trab"));
        fs::remove_dir_all(&store.dir).unwrap();
    }
}
