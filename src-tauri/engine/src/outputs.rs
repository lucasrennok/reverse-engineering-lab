//! Código recuperado pelas ferramentas: pseudocódigo do Ghidra e pastas do JADX, Apktool e ILSpy.

use crate::error::{AppError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const MAX_FILES: usize = 60_000;
const MAX_TEXT: u64 = 3 * 1024 * 1024;

/// Ferramentas cuja saída é uma pasta de arquivos.
pub const FOLDERS: &[&str] = &["jadx", "apktool", "ilspy"];

#[derive(Debug, Clone, Deserialize)]
pub struct Pseudo {
    pub offset: u64,
    /// Onde o Ghidra carregou o programa; em ELF com PIE é diferente do endereço do arquivo.
    #[serde(default)]
    pub base: u64,
    pub name: String,
    pub code: String,
}

pub type PseudoMap = HashMap<u64, Pseudo>;

/// Lê o resultado do Ghidra. As linhas mais novas substituem as antigas; linha incompleta é ignorada.
pub fn pseudocode(path: &Path, base: u64) -> PseudoMap {
    let Ok(file) = fs::File::open(path) else {
        return PseudoMap::new();
    };
    BufReader::new(file)
        .lines()
        .map_while(|line| line.ok())
        .filter_map(|line| serde_json::from_str::<Pseudo>(&line).ok())
        .map(|item| (base + item.offset, item))
        .collect()
}

static LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b((?:thunk_|PTR_)?(?:FUN|SUB|LAB|DAT|UNK|caseD|switchD)_)([0-9a-f]{6,16})\b")
        .expect("regra de rótulo válida")
});

/// Troca os rótulos automáticos do Ghidra pelos nomes e endereços usados no resto do app.
pub fn relabel(item: &Pseudo, base: u64, own: &str, name: impl Fn(u64) -> Option<String>) -> String {
    let code = LABEL.replace_all(&item.code, |c: &regex::Captures| {
        let Some(va) = u64::from_str_radix(&c[2], 16).ok().and_then(|a| a.checked_sub(item.base)).map(|a| a + base)
        else {
            return c[0].to_string();
        };
        match name(va) {
            Some(name) if c[1].ends_with("FUN_") && !c[1].starts_with("PTR") => name,
            _ => format!("{}{va:x}", &c[1]),
        }
    });
    if item.name.is_empty() || item.name == own || LABEL.is_match(&item.name) {
        return code.into_owned();
    }
    Regex::new(&format!(r"\b{}\b", regex::escape(&item.name)))
        .map_or_else(|_| code.to_string(), |r| r.replace_all(&code, regex::NoExpand(own)).into_owned())
}

/// Caminhos relativos, com "/" em qualquer sistema.
pub fn files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if kind.is_file() && out.len() < MAX_FILES => {
                    if let Ok(relative) = path.strip_prefix(root) {
                        let parts: Vec<_> = relative.iter().map(|p| p.to_string_lossy()).collect();
                        out.push(parts.join("/"));
                    }
                }
                _ => {}
            }
        }
    }
    out.sort_unstable();
    out
}

/// Junta `root` e `relative` sem deixar sair da pasta.
pub fn inside(root: &Path, relative: &str) -> Result<PathBuf> {
    let relative = Path::new(relative);
    let safe = relative.components().all(|c| matches!(c, Component::Normal(_)));
    let path = root.join(relative);
    let real = safe
        .then(|| fs::canonicalize(&path).ok())
        .flatten()
        .filter(|p| fs::canonicalize(root).is_ok_and(|r| p.starts_with(r)));
    real.map(|_| path).ok_or_else(|| {
        AppError::new("Ler código", "Arquivo não encontrado na saída da ferramenta").detail(relative.display())
    })
}

pub fn text(path: &Path) -> Result<(String, bool)> {
    let fail = |error: std::io::Error| AppError::new("Ler código", "Não foi possível ler o arquivo").detail(error);
    let file = fs::File::open(path).map_err(fail)?;
    let truncated = file.metadata().map_err(fail)?.len() > MAX_TEXT;
    let mut bytes = Vec::new();
    file.take(MAX_TEXT).read_to_end(&mut bytes).map_err(fail)?;
    if bytes.iter().take(4096).any(|&b| b == 0) {
        return Err(AppError::new("Ler código", "Este arquivo não é texto")
            .hint("Use \"Abrir como amostra\" para ver em hexadecimal."));
    }
    Ok((String::from_utf8_lossy(&bytes).into_owned(), truncated))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Match {
    pub tool: String,
    pub path: String,
    pub line: usize,
    pub text: String,
}

pub fn is_source(path: &str) -> bool {
    let extension = path.rsplit('.').next().unwrap_or("").to_lowercase();
    ["java", "kt", "smali", "xml", "cs", "json", "js", "txt", "yml", "properties", "html", "csproj"]
        .contains(&extension.as_str())
}

/// Procura um texto (já em minúsculas) nos arquivos de uma ferramenta, com tempo e quantidade limitados.
pub fn grep(root: &Path, tool: &str, needle: &str, limit: usize, budget: Duration) -> Vec<Match> {
    let started = Instant::now();
    let mut out = Vec::new();
    for path in files(root).into_iter().filter(|p| is_source(p)) {
        if out.len() >= limit || started.elapsed() > budget {
            break;
        }
        let Ok(bytes) = fs::read(root.join(&path)) else {
            continue;
        };
        let content = String::from_utf8_lossy(&bytes);
        for (index, line) in content.lines().enumerate() {
            if line.to_lowercase().contains(needle) {
                out.push(Match {
                    tool: tool.into(),
                    path: path.clone(),
                    line: index + 1,
                    text: line.trim().chars().take(200).collect(),
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pseudocodigo_usa_os_nomes_do_app() {
        let item = Pseudo {
            offset: 0x100,
            base: 0x10_0000,
            name: "main".into(),
            code: "int main(void) { FUN_00100200(); return DAT_00104000; }".into(),
        };
        let code = relabel(&item, 0, "inicio", |va| (va == 0x200).then(|| "confere_senha".into()));
        assert_eq!(code, "int inicio(void) { confere_senha(); return DAT_4000; }");
    }

    #[test]
    fn nao_deixa_sair_da_pasta() {
        let root = std::env::temp_dir().join(format!("sentinel-inside-{}", std::process::id()));
        fs::create_dir_all(root.join("a")).unwrap();
        fs::write(root.join("a/b.txt"), "Olá Mundo").unwrap();
        assert!(inside(&root, "a/b.txt").is_ok());
        for bad in ["../b", "/etc/passwd", "a/../../b", ""] {
            assert!(inside(&root, bad).is_err() || bad.is_empty(), "{bad}");
        }
        assert_eq!(grep(&root, "jadx", "mundo", 5, Duration::from_secs(1)).len(), 1);
        fs::remove_dir_all(root).unwrap();
    }
}
