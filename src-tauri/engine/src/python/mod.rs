//! Programas Python empacotados com o PyInstaller: acha o pacote dentro do executável e o separa em arquivos.
//!
//! ```text
//! python/
//!   programa/     o que o autor escreveu e o executável roda primeiro
//!   modulos/      módulos importados, fora a biblioteca padrão
//!   arquivos/     imagens, bibliotecas nativas e outros dados
//!   pyc/          os módulos compilados originais, para usar em um descompilador
//! ```

mod listing;
mod marshal;

use crate::error::{AppError, Result};
use crate::jobs::Progress;
use marshal::Obj;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::LazyLock;

pub const AREA: &str = "Extrair Python";
pub const NAME: &str = "Extrator Python";
const COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
/// Um pacote adulterado pode anunciar gigabytes; daqui em diante o app para de gravar.
const MAX_TOTAL: u64 = 1024 * 1024 * 1024;
const MAX_ENTRY: u64 = 400 * 1024 * 1024;
const MAX_ENTRIES: usize = 60_000;

static STANDARD: LazyLock<HashSet<&str>> = LazyLock::new(|| include_str!("stdlib.txt").split_whitespace().collect());

/// Onde o pacote está dentro do executável.
#[derive(Debug, Clone, Copy)]
pub struct Package {
    start: usize,
    index: usize,
    index_len: usize,
    /// 12 para Python 3.12.
    minor: u32,
}

impl Package {
    pub fn version(&self) -> String {
        format!("3.{}", self.minor)
    }
}

struct Entry<'a> {
    name: String,
    kind: u8,
    packed: bool,
    data: &'a [u8],
}

fn u32be(data: &[u8], at: usize) -> Option<usize> {
    data.get(at..at.checked_add(4)?).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

/// Procura a marca do PyInstaller do fim para o começo: depois dela só vem a assinatura digital.
pub fn find(data: &[u8]) -> Option<Package> {
    let mut end = data.len();
    // O próprio carregador e textos sobre o PyInstaller podem citar a marca; só vale a que fecha as contas.
    for _ in 0..8 {
        let at = memchr::memmem::rfind(&data[..end], COOKIE)?;
        if let Some(package) = [88, 24].into_iter().find_map(|size| cookie(data, at, size)) {
            return Some(package);
        }
        end = at;
    }
    None
}

fn cookie(data: &[u8], at: usize, size: usize) -> Option<Package> {
    let len = u32be(data, at + 8)?;
    let version = u32be(data, at + 20)? as u32;
    let (major, minor) = if version >= 100 { (version / 100, version % 100) } else { (version / 10, version % 10) };
    let start = at.checked_add(size)?.checked_sub(len)?;
    let index = start.checked_add(u32be(data, at + 12)?)?;
    let index_len = u32be(data, at + 16)?;
    let package = Package { start, index, index_len, minor };
    let fits = major == 3 && index_len > 0 && index.checked_add(index_len)? <= at;
    (fits && !entries(data, &package).is_empty()).then_some(package)
}

fn entries<'a>(data: &'a [u8], package: &Package) -> Vec<Entry<'a>> {
    let mut out = Vec::new();
    let end = package.index + package.index_len;
    let mut at = package.index;
    while at + 18 <= end && out.len() < MAX_ENTRIES {
        let Some(size) = u32be(data, at).filter(|&size| size >= 18 && at + size <= end) else { break };
        let field = |delta| u32be(data, at + delta).unwrap_or(0);
        let from = package.start.saturating_add(field(4));
        let name = data[at + 18..at + size].split(|&b| b == 0).next().unwrap_or_default();
        if let Some(part) = data.get(from..from.saturating_add(field(8))) {
            out.push(Entry {
                name: String::from_utf8_lossy(name).into_owned(),
                kind: data[at + 17],
                packed: data[at + 16] == 1,
                data: part,
            });
        }
        at += size;
    }
    out
}

fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data).take(MAX_ENTRY + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= MAX_ENTRY).then_some(out)
}

impl Entry<'_> {
    fn bytes(&self) -> Option<Vec<u8>> {
        if self.packed {
            inflate(self.data)
        } else {
            Some(self.data.to_vec())
        }
    }
}

/// O nome vem da amostra. Sobra um caminho relativo que o Windows aceita e que não sai da pasta.
fn safe(name: &str) -> PathBuf {
    const RESERVED: &[&str] = &["con", "prn", "aux", "nul"];
    let mut path = PathBuf::new();
    for part in name.split(['/', '\\']) {
        let clean: String = part
            .chars()
            .map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') { '_' } else { c })
            .take(120)
            .collect();
        let clean = clean.trim_end_matches(['.', ' ']);
        if clean.is_empty() {
            continue;
        }
        let stem = clean.split('.').next().unwrap_or("").to_lowercase();
        let port = stem.len() == 4 && (stem.starts_with("com") || stem.starts_with("lpt"));
        path.push(if RESERVED.contains(&stem.as_str()) || port { format!("_{clean}") } else { clean.into() });
    }
    if path.as_os_str().is_empty() {
        path.push("sem-nome");
    }
    path
}

/// Acrescenta a extensão sem trocar o que já parece uma ("a.b" vira "a.b.pyc").
fn with(path: &Path, extension: &str) -> PathBuf {
    let mut text = path.as_os_str().to_owned();
    text.push(extension);
    text.into()
}

/// Partes do próprio PyInstaller, que não interessam a quem estuda o programa.
fn internal(name: &str) -> bool {
    name.starts_with("pyi") || name.starts_with("_pyi") || name == "PyInstaller" || name.starts_with("PyInstaller.")
}

struct Output<'a> {
    root: &'a Path,
    minor: u32,
    written: u64,
    scripts: usize,
    modules: usize,
    files: usize,
    unread: usize,
    skipped: usize,
}

impl Output<'_> {
    fn save(&mut self, folder: &str, path: &Path, data: &[u8]) -> bool {
        self.written += data.len() as u64;
        let target = self.root.join(folder).join(path);
        // Uma falha isolada (antivírus, nome longo demais) não perde o resto.
        let done = self.written <= MAX_TOTAL
            && target.parent().is_some_and(|dir| fs::create_dir_all(dir).is_ok())
            && fs::write(&target, data).is_ok();
        self.skipped += usize::from(!done);
        done
    }

    fn module(&mut self, folder: Option<&str>, path: &Path, title: &str, code: &[u8]) {
        // Versões antigas do PyInstaller já guardam alguns módulos com o cabeçalho.
        let magic = listing::magic(self.minor);
        let code = match (magic, code) {
            (Some(magic), [a, b, b'\r', b'\n', ..]) if u16::from_le_bytes([*a, *b]) == magic => {
                code.get(16..).unwrap_or(&[])
            }
            _ => code,
        };
        if let Some(magic) = magic {
            let mut file = magic.to_le_bytes().to_vec();
            file.extend(b"\r\n\0\0\0\0\0\0\0\0\0\0\0\0");
            file.extend(code);
            self.save("pyc", &with(path, ".pyc"), &file);
        }
        let Some(folder) = folder else { return };
        let text = marshal::read(code, self.minor).and_then(|module| listing::write(title, &module, self.minor));
        match text {
            Some(text) if self.save(folder, &with(path, ".pyasm"), text.as_bytes()) => {
                if folder == "programa" {
                    self.scripts += 1;
                } else {
                    self.modules += 1;
                }
            }
            Some(_) => {}
            None => self.unread += 1,
        }
    }
}

/// Separa o pacote em arquivos. A mensagem devolvida resume o resultado.
pub fn extract(data: &[u8], root: &Path, progress: &Progress) -> Result<String> {
    let package = find(data).ok_or_else(|| AppError::new(AREA, "Este arquivo não tem um pacote do PyInstaller"))?;
    let list = entries(data, &package);
    let minor = package.minor;
    if list.iter().any(|entry| entry.name.contains("pyimod00_crypto_key")) {
        progress.line("O autor pediu ao PyInstaller para cifrar os módulos; o que estiver cifrado não será lido.");
    }
    let mut out = Output { root, minor, written: 0, scripts: 0, modules: 0, files: 0, unread: 0, skipped: 0 };
    let stop = || AppError::new(AREA, "Cancelado por você");
    for (at, entry) in list.iter().enumerate() {
        if progress.cancelled() {
            return Err(stop());
        }
        progress.step(at, list.len());
        if matches!(entry.kind, b'o' | b'd' | b'n') {
            continue;
        }
        let Some(bytes) = entry.bytes() else {
            out.skipped += 1;
            continue;
        };
        let path = safe(&entry.name);
        match entry.kind {
            b's' => {
                let folder = (!internal(&entry.name)).then_some("programa");
                out.module(folder, &path, &format!("{}.py", entry.name), &bytes);
            }
            b'm' | b'M' => out.module(None, &path, &entry.name, &bytes),
            b'z' => {
                let modules = library(&bytes, minor).ok_or_else(|| {
                    AppError::new(AREA, "Não foi possível ler a lista de módulos").detail(format!(
                        "Python {}, {}",
                        package.version(),
                        entry.name
                    ))
                })?;
                progress.line(format!("{} módulos em {}", modules.len(), entry.name));
                for (index, module) in modules.iter().enumerate() {
                    if progress.cancelled() {
                        return Err(stop());
                    }
                    progress.step(index, modules.len());
                    let Some(code) = inflate(module.data) else {
                        out.unread += 1;
                        continue;
                    };
                    let mut path = safe(&module.name.replace('.', "/"));
                    if module.package {
                        path.push("__init__");
                    }
                    let first = module.name.split('.').next().unwrap_or("");
                    let known = STANDARD.contains(first) || internal(&module.name);
                    out.module((!known).then_some("modulos"), &path, &module.name, &code);
                }
            }
            _ => out.files += usize::from(out.save("arquivos", &path, &bytes)),
        }
    }
    let mut message = format!(
        "Python {}: {} do programa, {} de módulos e {} outros arquivos",
        package.version(),
        out.scripts,
        out.modules,
        out.files
    );
    if out.unread > 0 {
        message += &format!(". {} módulos não puderam ser lidos", out.unread);
        if listing::magic(minor).is_none() {
            message += " (o app conhece do Python 3.8 ao 3.14)";
        }
    }
    if out.skipped > 0 {
        message += &format!(". {} arquivos não foram gravados", out.skipped);
    }
    Ok(message)
}

struct Module<'a> {
    name: String,
    package: bool,
    data: &'a [u8],
}

/// Arquivo PYZ: um índice em `marshal` e cada módulo compactado à parte.
fn library(data: &[u8], minor: u32) -> Option<Vec<Module<'_>>> {
    if !data.starts_with(b"PYZ\0") {
        return None;
    }
    let index = marshal::read(data.get(u32be(data, 8)?..)?, minor)?;
    let one = |name: &Rc<Obj>, info: &Rc<Obj>| {
        let info = info.items();
        let kind = info.first()?.int()?;
        let from = usize::try_from(info.get(1)?.int()?).ok()?;
        let len = usize::try_from(info.get(2)?.int()?).ok()?;
        let data = data.get(from..from.checked_add(len)?)?;
        // 3 é uma pasta sem código; 2 são dados.
        (len > 0 && kind < 2).then(|| Module { name: name.text().unwrap_or("?").into(), package: kind == 1, data })
    };
    Some(match &*index {
        Obj::Dict(items) => items.iter().filter_map(|(name, info)| one(name, info)).collect(),
        list => list.items().iter().filter_map(|pair| one(pair.items().first()?, pair.items().get(1)?)).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomes_da_amostra_nao_saem_da_pasta() {
        assert_eq!(safe("../../a/./b.txt"), Path::new("a/b.txt"));
        assert_eq!(safe("C:\\Windows\\x."), Path::new("C_/Windows/x"));
        assert_eq!(safe("/etc/passwd"), Path::new("etc/passwd"));
        assert_eq!(safe("CON.txt"), Path::new("_CON.txt"));
        assert_eq!(safe(".."), Path::new("sem-nome"));
        assert_eq!(with(Path::new("a/b.c"), ".pyc"), Path::new("a/b.c.pyc"));
    }

    #[test]
    fn marca_solta_nao_e_um_pacote() {
        assert!(find(b"").is_none());
        assert!(find(&[COOKIE, &[0xff; 100]].concat()).is_none());
        assert!(find(&[&[0; 200], COOKIE, &[0; 10]].concat()).is_none());
    }
}
