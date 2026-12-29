//! Código recuperado pelas ferramentas: pseudocódigo do Ghidra e pastas do JADX, Apktool e ILSpy.

use crate::error::{AppError, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const MAX_FILES: usize = 60_000;
const MAX_TEXT: u64 = 3 * 1024 * 1024;

/// Ferramentas cuja saída é uma pasta de arquivos.
pub const FOLDERS: &[&str] = &["jadx", "apktool", "ilspy", "python"];

#[derive(Debug, Clone, Deserialize)]
pub struct Pseudo {
    pub offset: u64,
    /// Onde o Ghidra carregou o programa; em ELF com PIE é diferente do endereço do arquivo.
    #[serde(default)]
    pub base: u64,
    pub name: String,
    pub code: String,
}

pub type PseudoMap = BTreeMap<u64, Pseudo>;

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

/// Deixa só a versão mais nova de cada função. Sem isso, cada nova execução do Ghidra
/// repetiria tudo, e a linha cortada por um cancelamento estragaria a seguinte.
pub fn compact(path: &Path) -> std::io::Result<()> {
    let mut newest = BTreeMap::new();
    for line in String::from_utf8_lossy(&fs::read(path)?).lines() {
        if let Ok(item) = serde_json::from_str::<Pseudo>(line) {
            newest.insert(item.offset, line.to_string());
        }
    }
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, newest.into_values().map(|line| line + "\n").collect::<String>())?;
    fs::rename(&temporary, path)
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
            // O Apktool deixa aqui os restos da última montagem; não são código do app.
            let leftovers = dir == root && path.file_name().is_some_and(|n| n == "build" || n == "dist");
            match entry.file_type() {
                Ok(kind) if kind.is_dir() && leftovers && root.join("apktool.yml").is_file() => {}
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

/// Onde o Apktool colocou um método: arquivo e linha.
pub fn smali(root: &Path, dex: &str, class: &str, method: &str, signature: &str) -> Option<(String, usize)> {
    let folder = dex.strip_suffix(".dex")?.replacen("classes", "smali_classes", 1);
    let folder = if folder == "smali_classes" { "smali" } else { &folder };
    let relative = format!("{folder}/{}.smali", class.strip_prefix('L')?.strip_suffix(';')?);
    let (code, _) = text(&inside(root, &relative).ok()?).ok()?;
    let ending = format!(" {method}{signature}");
    let line = code.lines().position(|l| l.starts_with(".method") && l.trim_end().ends_with(&ending));
    Some((relative, line.map_or(1, |at| at + 1)))
}

// ---- Edição ------------------------------------------------------------

/// Guarda o original na primeira edição, para poder desfazer.
pub fn write(root: &Path, backup: &Path, relative: &str, content: &str) -> Result<()> {
    let area = "Editar arquivo";
    let fail = |error: std::io::Error| AppError::new(area, "Não foi possível salvar o arquivo").detail(error);
    let path = inside(root, relative)?;
    let (_, truncated) = text(&path)?;
    if truncated {
        return Err(AppError::new(area, "Arquivo grande demais para editar aqui")
            .hint("Use Abrir pasta e edite em outro programa. Remontar usa o que estiver na pasta."));
    }
    let saved = backup.join(relative);
    if !saved.is_file() {
        fs::create_dir_all(saved.parent().unwrap_or(backup)).and_then(|()| fs::copy(&path, &saved)).map_err(fail)?;
    }
    // O editor trabalha só com \n; o arquivo continua com o fim de linha que já tinha.
    let content = content.replace("\r\n", "\n");
    let original = fs::read(&saved).map_err(fail)?;
    let windows = memchr::memmem::find(&original, b"\r\n").is_some();
    let content = if windows { content.replace('\n', "\r\n") } else { content };
    if original == content.as_bytes() {
        return undo(root, backup, relative);
    }
    fs::write(path, content).map_err(fail)
}

pub fn undo(root: &Path, backup: &Path, relative: &str) -> Result<()> {
    let fail = |error: std::io::Error| AppError::new("Editar arquivo", "Não foi possível desfazer").detail(error);
    let path = inside(root, relative)?;
    let saved = inside(backup, relative)?;
    fs::copy(&saved, path).map_err(fail)?;
    fs::remove_file(saved).map_err(fail)
}

/// O arquivo mais novo da pasta, para saber se o APK remontado já ficou velho.
pub fn newest(root: &Path, paths: &[String]) -> Option<std::time::SystemTime> {
    paths.iter().filter_map(|p| fs::metadata(root.join(p)).ok()?.modified().ok()).max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn edita_desfaz_e_acha_o_metodo_no_smali() {
        let base = std::env::temp_dir().join(format!("sentinel-edicao-{}", std::process::id()));
        let (root, backup) = (base.join("saida"), base.join("original"));
        fs::create_dir_all(root.join("smali_classes2/a/b")).unwrap();
        let file = "smali_classes2/a/b/C.smali";
        let original = ".class La/b/C;\r\n.method public run(I)V\r\n.end method\r\n";
        fs::write(root.join(file), original).unwrap();
        assert_eq!(smali(&root, "classes2.dex", "La/b/C;", "run", "(I)V"), Some((file.into(), 2)));

        write(&root, &backup, file, &original.replace("\r\n", "\n").replace("public", "private")).unwrap();
        write(&root, &backup, file, ".class La/b/C;\n# segunda\n").unwrap();
        assert_eq!(fs::read_to_string(root.join(file)).unwrap(), ".class La/b/C;\r\n# segunda\r\n");
        assert_eq!(files(&backup), [file]);
        undo(&root, &backup, file).unwrap();
        assert_eq!(fs::read_to_string(root.join(file)).unwrap(), original);
        assert!(files(&backup).is_empty());
        assert!(write(&root, &backup, "../fora.txt", "x").is_err());
        // Voltar à mão ao texto original também conta como desfazer.
        write(&root, &backup, file, "x").unwrap();
        write(&root, &backup, file, original).unwrap();
        assert!(files(&backup).is_empty());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn repetir_o_ghidra_nao_duplica_funcoes() {
        let path = std::env::temp_dir().join(format!("sentinel-compacta-{}.jsonl", std::process::id()));
        let line = |offset: u64, code: &str| json!({ "offset": offset, "name": "f", "code": code }).to_string();
        let text = [line(2, "antiga"), line(1, "única"), line(2, "nova"), "{\"offset\": 3, \"na".into()].join("\n");
        fs::write(&path, text).unwrap();
        compact(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{}\n{}\n", line(1, "única"), line(2, "nova")));
        fs::remove_file(path).unwrap();
    }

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
