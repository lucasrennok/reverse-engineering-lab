//! Modelo comum de uma amostra. PE, ELF e DEX viram a mesma estrutura de funções,
//! strings, importações e referências; por isso todas as telas conversam entre si.

use serde::{Serialize, Serializer};
use std::collections::HashMap;

pub fn addr<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("0x{value:x}"))
}

fn opt_addr<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => addr(value, serializer),
        None => serializer.serialize_none(),
    }
}

/// Endereços trafegam como texto: um u64 não cabe com segurança em um número do JavaScript.
pub fn parse_addr(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Pe,
    Dotnet,
    Elf,
    Apk,
    Dex,
    Jar,
    Zip,
    Raw,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Pe => "Executável Windows (PE)",
            Kind::Dotnet => "Programa .NET (PE)",
            Kind::Elf => "Binário Linux/Android (ELF)",
            Kind::Apk => "Aplicativo Android (APK)",
            Kind::Dex => "Bytecode Android (DEX)",
            Kind::Jar => "Pacote Java (JAR)",
            Kind::Zip => "Arquivo ZIP",
            Kind::Raw => "Formato não reconhecido",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Area {
    Code,
    Data,
    Resource,
    Import,
    Other,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Section {
    pub name: String,
    #[serde(serialize_with = "addr")]
    pub va: u64,
    pub vsize: u64,
    pub offset: u64,
    pub size: u64,
    pub perms: String,
    pub entropy: f32,
    pub area: Area,
}

impl Section {
    pub fn executable(&self) -> bool {
        self.perms.contains('x')
    }

    pub fn contains(&self, va: u64) -> bool {
        va >= self.va && va - self.va < self.vsize.max(self.size)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Function {
    #[serde(serialize_with = "addr")]
    pub id: u64,
    pub name: String,
    /// Classe (DEX) ou seção (nativo).
    pub group: String,
    pub size: u64,
    /// Como a função foi encontrada.
    pub origin: &'static str,
    /// Função que só repassa a chamada para uma importação.
    pub thunk: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Import {
    #[serde(serialize_with = "addr")]
    pub id: u64,
    pub library: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Export {
    #[serde(serialize_with = "addr")]
    pub id: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Text {
    /// Chave usada nas referências: endereço virtual (nativo) ou id de string (DEX).
    #[serde(serialize_with = "opt_addr")]
    pub key: Option<u64>,
    pub offset: Option<u64>,
    pub value: String,
    pub source: String,
    pub category: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RefKind {
    Call,
    Jump,
    Data,
}

#[derive(Debug, Clone, Copy)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: RefKind,
}

/// Referências cruzadas indexadas pelos dois lados.
#[derive(Debug, Default)]
pub struct Xrefs {
    by_to: Vec<Xref>,
    by_from: Vec<Xref>,
}

impl Xrefs {
    pub fn new(mut refs: Vec<Xref>) -> Self {
        refs.sort_unstable_by_key(|x| (x.from, x.to));
        refs.dedup_by_key(|x| (x.from, x.to));
        let by_from = refs.clone();
        refs.sort_unstable_by_key(|x| (x.to, x.from));
        Self { by_to: refs, by_from }
    }

    pub fn to(&self, start: u64, len: u64) -> &[Xref] {
        let end = start.saturating_add(len.max(1));
        let a = self.by_to.partition_point(|x| x.to < start);
        let b = self.by_to.partition_point(|x| x.to < end);
        &self.by_to[a..b]
    }

    pub fn from(&self, start: u64, len: u64) -> &[Xref] {
        let end = start.saturating_add(len.max(1));
        let a = self.by_from.partition_point(|x| x.from < start);
        let b = self.by_from.partition_point(|x| x.from < end);
        &self.by_from[a..b]
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Fact {
    pub label: String,
    pub value: String,
    /// "bom", "ruim" ou vazio.
    pub tone: &'static str,
    pub help: String,
}

impl Fact {
    pub fn new(label: &str, value: impl Into<String>) -> Self {
        Self { label: label.into(), value: value.into(), tone: "", help: String::new() }
    }

    pub fn check(label: &str, on: bool, help: &str) -> Self {
        Self {
            label: label.into(),
            value: if on { "Ativo" } else { "Ausente" }.into(),
            tone: if on { "bom" } else { "ruim" },
            help: help.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub label: String,
    /// "import", "string", "section", "package" ou "function".
    pub kind: &'static str,
    pub target: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub title: String,
    /// "alto", "atencao" ou "info".
    pub level: &'static str,
    pub topic: &'static str,
    pub explain: String,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MapCell {
    pub offset: u64,
    pub entropy: f32,
    pub area: Area,
    pub name: String,
}

/// Dados que só binários nativos têm.
#[derive(Debug, Clone, Default)]
pub struct Native {
    pub bits: u32,
    pub arch: Arch,
    pub base: u64,
    pub entry: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Arch {
    X86,
    Arm64,
    Arm,
    #[default]
    Unsupported,
}

pub struct Analysis {
    pub path: std::path::PathBuf,
    pub name: String,
    pub kind: Kind,
    pub bytes: Vec<u8>,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub facts: Vec<Fact>,
    pub protections: Vec<Fact>,
    pub sections: Vec<Section>,
    pub functions: Vec<Function>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub strings: Vec<Text>,
    pub xrefs: Xrefs,
    pub findings: Vec<Finding>,
    pub map: Vec<MapCell>,
    pub warnings: Vec<String>,
    pub native: Option<Native>,
    pub dex: Vec<crate::android::dex::Dex>,
    /// Id único de cada método citado, por DEX (o mesmo método pode ser citado em vários).
    pub dex_ids: Vec<Vec<u64>>,
    pub package: Option<crate::android::Package>,
    /// Programa Python dentro do executável.
    pub python: Option<crate::python::Package>,
    pub import_index: HashMap<u64, usize>,
    /// (chave, posição em `strings`), em ordem de chave.
    pub string_index: Vec<(u64, usize)>,
}

impl Analysis {
    pub fn section_at(&self, va: u64) -> Option<&Section> {
        self.sections.iter().find(|s| s.contains(va))
    }

    pub fn offset_of(&self, va: u64) -> Option<u64> {
        self.native.as_ref()?;
        let section = self.section_at(va)?;
        let delta = va - section.va;
        (delta < section.size).then_some(section.offset + delta)
    }

    pub fn va_of(&self, offset: u64) -> Option<u64> {
        self.native.as_ref()?;
        self.sections
            .iter()
            .find(|s| s.va != 0 && offset >= s.offset && offset - s.offset < s.size)
            .map(|s| s.va + (offset - s.offset))
    }

    /// Função que contém o endereço.
    pub fn function_at(&self, va: u64) -> Option<&Function> {
        let at = self.functions.partition_point(|f| f.id <= va);
        let function = self.functions.get(at.checked_sub(1)?)?;
        (va - function.id < function.size.max(1)).then_some(function)
    }

    pub fn function(&self, id: u64) -> Option<&Function> {
        self.functions.binary_search_by_key(&id, |f| f.id).ok().map(|at| &self.functions[at])
    }

    pub fn import(&self, id: u64) -> Option<&Import> {
        self.import_index.get(&id).map(|&at| &self.imports[at])
    }

    /// Texto que contém o endereço e quantos bytes depois do começo dele. Compiladores como o do
    /// Rust guardam textos colados, então a referência pode cair no meio.
    pub fn string_at(&self, id: u64) -> Option<(usize, u64)> {
        let at = self.string_index.partition_point(|&(key, _)| key <= id);
        let (key, index) = *self.string_index.get(at.checked_sub(1)?)?;
        let delta = id - key;
        (delta < self.string_span(&self.strings[index])).then_some((index, delta))
    }

    /// Quantos bytes de endereço uma string ocupa (para achar referências ao meio dela).
    pub fn string_span(&self, text: &Text) -> u64 {
        if self.native.is_none() {
            1
        } else if text.source == "UTF-16" {
            text.value.encode_utf16().count() as u64 * 2
        } else {
            text.value.len() as u64
        }
    }
}
