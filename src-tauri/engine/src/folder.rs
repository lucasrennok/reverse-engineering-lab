//! Análise de uma pasta inteira: o que cada arquivo é, os sinais dele e as regras YARA que batem.

use crate::analyze;
use crate::error::{AppError, Result};
use crate::jobs::Progress;
use crate::settings::Settings;
use crate::yara::{self, Ready};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub const AREA: &str = "Analisar pasta";
const MAX_FILES: usize = 5000;
/// Trechos guardados por regra; o resto aparece ao abrir o arquivo.
const MAX_HITS: usize = 5;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Row {
    path: String,
    /// Caminho a partir da pasta escolhida.
    name: String,
    size: u64,
    kind: Option<crate::model::Kind>,
    kind_label: &'static str,
    /// (nível, título) de cada sinal.
    findings: Vec<(&'static str, String)>,
    yara: Vec<Value>,
    error: String,
}

/// Resultado da última pasta. Enche aos poucos, enquanto a tarefa roda.
#[derive(Default)]
pub struct Scan {
    folder: PathBuf,
    total: usize,
    cut: bool,
    rules: Vec<String>,
    problems: Vec<String>,
    rows: Vec<Row>,
}

impl Scan {
    pub fn new(folder: &Path, list: &List, rules: &[Ready], problems: &[AppError]) -> Self {
        Self {
            folder: folder.into(),
            total: list.files.len(),
            cut: list.cut,
            rules: rules.iter().flat_map(Ready::rules).collect(),
            problems: problems.iter().map(|p| p.message.clone()).collect(),
            rows: Vec::with_capacity(list.files.len()),
        }
    }

    /// Só as linhas novas, a partir da posição que a interface já tem.
    pub fn rows(&self, from: usize) -> Value {
        json!({
            "folder": self.folder.display().to_string(), "total": self.total, "cut": self.cut,
            "rules": self.rules, "problems": self.problems, "done": self.rows.len(),
            "rows": self.rows.get(from..).unwrap_or(&[]),
        })
    }
}

pub struct List {
    pub files: Vec<PathBuf>,
    /// A pasta tinha mais arquivos que o limite.
    pub cut: bool,
}

/// Arquivos da pasta e das subpastas. Não segue atalhos, que poderiam sair dela ou dar voltas.
pub fn list(folder: &Path, own: &Path) -> Result<List> {
    fs::read_dir(folder).map_err(|error| {
        AppError::new(AREA, "Não foi possível abrir a pasta").detail(format!("{}: {error}", folder.display()))
    })?;
    let (mut files, mut cut) = (Vec::new(), false);
    let mut pending = vec![folder.to_path_buf()];
    'walk: while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() && path != own => pending.push(path),
                Ok(kind) if kind.is_file() && entry.metadata().is_ok_and(|m| m.len() > 0) => {
                    if files.len() == MAX_FILES {
                        cut = true;
                        break 'walk;
                    }
                    files.push(path);
                }
                _ => {}
            }
        }
    }
    if files.is_empty() {
        return Err(AppError::new(AREA, "A pasta não tem arquivos para analisar").detail(folder.display()));
    }
    files.sort();
    Ok(List { files, cut })
}

pub fn run(scan: &Mutex<Scan>, files: &[PathBuf], rules: &[Ready], settings: &Settings, progress: &Progress) -> String {
    let open = || scan.lock().unwrap_or_else(|e| e.into_inner());
    let folder = open().folder.clone();
    let next = AtomicUsize::new(0);
    // Cada arquivo fica inteiro na memória; poucos por vez evitam travar o computador.
    let workers = settings.threads().clamp(1, 4) as usize;
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while !progress.cancelled() {
                    let Some(path) = files.get(next.fetch_add(1, Ordering::Relaxed)) else { break };
                    let row = inspect(path, &folder, rules, settings);
                    if !row.error.is_empty() {
                        progress.line(format!("{}: {}", row.name, row.error));
                    }
                    let mut scan = open();
                    scan.rows.push(row);
                    progress.step(scan.rows.len(), files.len());
                }
            });
        }
    });
    let scan = open();
    let hits = scan.rows.iter().filter(|row| !row.yara.is_empty()).count();
    let failed = scan.rows.iter().filter(|row| !row.error.is_empty()).count();
    let mut message = format!("{} de {} arquivos analisados, {hits} com regra sua", scan.rows.len(), files.len());
    if failed > 0 {
        message += &format!(", {failed} com problema");
    }
    message
}

fn inspect(path: &Path, folder: &Path, rules: &[Ready], settings: &Settings) -> Row {
    let mut row = Row {
        path: path.display().to_string(),
        name: path.strip_prefix(folder).unwrap_or(path).display().to_string(),
        size: fs::metadata(path).map_or(0, |m| m.len()),
        ..Row::default()
    };
    // Um arquivo estranho não pode derrubar a varredura dos outros.
    let result = catch_unwind(AssertUnwindSafe(|| {
        let analysis = analyze::load(path, settings)?;
        let mut hits = Vec::new();
        let mut problem = String::new();
        for ready in rules {
            match yara::scan(&analysis, ready) {
                Ok(found) => hits.extend(found),
                Err(error) => problem = error.message,
            }
        }
        for hit in &mut hits {
            if let Some(list) = hit["hits"].as_array_mut() {
                list.truncate(MAX_HITS);
            }
        }
        Ok::<_, AppError>((analysis, hits, problem))
    }));
    match result {
        Ok(Ok((analysis, hits, problem))) => {
            row.kind = Some(analysis.kind);
            row.kind_label = analysis.kind.label();
            row.findings = analysis.findings.iter().map(|f| (f.level, f.title.clone())).collect();
            row.yara = hits;
            row.error = problem;
        }
        Ok(Err(error)) => row.error = error.message,
        Err(_) => row.error = "O app encontrou um erro interno neste arquivo".into(),
    }
    row
}
