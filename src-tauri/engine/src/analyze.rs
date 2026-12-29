//! Transforma um arquivo em uma `Analysis`: identifica, lê, cruza referências e aplica as regras.

use crate::android::{self, dex, dex::Dex};
use crate::bytes::{entropy, find, hex};
use crate::error::{AppError, Result};
use crate::model::*;
use crate::native::{self, code, Image};
use crate::settings::Settings;
use crate::{python, rules, strings};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

const MAP_CELLS: u64 = 480;

pub fn load(path: &Path, settings: &Settings) -> Result<Analysis> {
    let area = "Abrir arquivo";
    let info = std::fs::metadata(path).map_err(|error| {
        AppError::new(area, "Não foi possível acessar o arquivo")
            .detail(format!("{}: {error}", path.display()))
            .hint("Confira se o arquivo ainda está no mesmo lugar e se o antivírus não o moveu para a quarentena.")
    })?;
    if !info.is_file() {
        return Err(AppError::new(area, "Escolha um arquivo, não uma pasta"));
    }
    let limit = u64::from(settings.max_file_mb) * 1024 * 1024;
    if info.len() > limit {
        return Err(AppError::new(
            area,
            format!("O arquivo tem {} MB e o limite atual é {} MB", info.len() / 1_048_576, settings.max_file_mb),
        )
        .hint("Aumente o limite em Configurações > Análise. O arquivo inteiro fica na memória durante a análise.")
        .page("configuracoes"));
    }
    if info.len() == 0 {
        return Err(AppError::new(area, "O arquivo está vazio"));
    }
    let bytes = std::fs::read(path).map_err(|error| {
        AppError::new(area, "Não foi possível ler o arquivo")
            .detail(error)
            .hint("O antivírus pode estar bloqueando a leitura. Analise amostras suspeitas em uma máquina virtual.")
    })?;
    let name = path.file_name().map_or_else(|| "amostra".into(), |n| n.to_string_lossy().into_owned());
    analyze(path, name, bytes, settings)
}

pub fn analyze(path: &Path, name: String, bytes: Vec<u8>, settings: &Settings) -> Result<Analysis> {
    let mut analysis = Analysis {
        path: path.to_path_buf(),
        name,
        kind: Kind::Raw,
        md5: hex(&Md5::digest(&bytes)),
        sha1: hex(&Sha1::digest(&bytes)),
        sha256: hex(&Sha256::digest(&bytes)),
        bytes,
        facts: Vec::new(),
        protections: Vec::new(),
        sections: Vec::new(),
        functions: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        strings: Vec::new(),
        xrefs: Xrefs::default(),
        findings: Vec::new(),
        map: Vec::new(),
        warnings: Vec::new(),
        native: None,
        dex: Vec::new(),
        dex_ids: Vec::new(),
        package: None,
        python: None,
        import_index: HashMap::new(),
        string_index: Vec::new(),
    };
    let min = settings.min_string as usize;
    let magic = &analysis.bytes[..analysis.bytes.len().min(8)];
    if magic.starts_with(b"MZ") {
        // Um "MZ" sem cabeçalho PE é um programa de DOS ou dado solto: ainda dá para ver em bytes.
        match native::pe::parse(&analysis.bytes) {
            Ok(image) => native_image(&mut analysis, image, min),
            Err(error) => raw(&mut analysis, min, Some(error)),
        }
    } else if magic.starts_with(b"\x7fELF") {
        match native::elf::parse(&analysis.bytes) {
            Ok(image) => native_image(&mut analysis, image, min),
            Err(error) => raw(&mut analysis, min, Some(error)),
        }
    } else if magic.starts_with(b"PK\x03\x04") {
        archive(&mut analysis, min)?;
    } else if magic.starts_with(b"dex\n") {
        analysis.kind = Kind::Dex;
        match Dex::parse(analysis.name.clone(), analysis.bytes.clone()) {
            Some(dex) => bytecode(&mut analysis, vec![dex], min),
            None => raw(&mut analysis, min, Some(AppError::new("DEX", "Cabeçalho DEX inválido"))),
        }
    } else {
        raw(&mut analysis, min, None);
    }

    analysis.import_index = analysis.imports.iter().enumerate().map(|(i, x)| (x.id, i)).collect();
    analysis.string_index = analysis.strings.iter().enumerate().filter_map(|(i, s)| Some((s.key?, i))).collect();
    analysis.string_index.sort_unstable();
    if analysis.strings.len() >= strings::MAX_STRINGS {
        analysis.warnings.push(format!("Só os primeiros {} textos foram guardados.", strings::MAX_STRINGS));
    }
    if matches!(analysis.kind, Kind::Pe | Kind::Elf) {
        analysis.python = python::find(&analysis.bytes);
        if let Some(package) = &analysis.python {
            let help = "O executável é só um carregador. O programa em Python está no pacote anexado a ele.";
            analysis.facts.push(Fact { help: help.into(), ..Fact::new("Versão do Python", package.version()) });
        }
    }
    build_map(&mut analysis);
    analysis.findings = rules::evaluate(&analysis);
    Ok(analysis)
}

fn raw(analysis: &mut Analysis, min: usize, problem: Option<AppError>) {
    if let Some(problem) = problem {
        analysis.warnings.push(problem.to_string());
    }
    analysis
        .warnings
        .push("Sem estrutura reconhecida: textos, busca de bytes e hexadecimal continuam disponíveis.".into());
    let mut found = Vec::new();
    strings::scan(&analysis.bytes, 0, min, &mut found);
    analysis.strings = found;
}

fn native_image(analysis: &mut Analysis, image: Image, min: usize) {
    let data = &analysis.bytes;
    let code = code::discover(data, &image);

    // Texto por região, para saber o endereço e descartar "textos" que são só código.
    let mut found = Vec::new();
    let mut regions: Vec<&Section> = image.sections.iter().filter(|s| s.size > 0).collect();
    regions.sort_by_key(|s| s.offset);
    let mut at = 0;
    let gap = |from: u64, to: u64, out: &mut Vec<Text>| {
        if to > from {
            strings::scan(&data[from as usize..to as usize], from, min, out);
        }
    };
    for section in regions {
        gap(at, section.offset, &mut found);
        let start = section.offset.max(at);
        let end = (section.offset + section.size).min(data.len() as u64);
        if end <= start {
            continue;
        }
        let first = found.len();
        strings::scan(&data[start as usize..end as usize], start, min, &mut found);
        if section.va != 0 {
            for text in &mut found[first..] {
                text.key = text.offset.map(|o| section.va + (o - section.offset));
            }
        }
        if section.executable() {
            let mut index = first;
            while index < found.len() {
                let text = &found[index];
                let used = text.key.is_some_and(|key| !code.xrefs.to(key, 1).is_empty());
                if used || text.value.len() >= 12 && text.category != "outro" {
                    index += 1;
                } else {
                    found.swap_remove(index);
                }
            }
            found[first..].sort_by_key(|t| t.offset);
        }
        at = end;
    }
    gap(at, data.len() as u64, &mut found);

    analysis.kind = match (image.dotnet, data.starts_with(b"MZ")) {
        (true, _) => Kind::Dotnet,
        (_, true) => Kind::Pe,
        _ => Kind::Elf,
    };
    if image.native.arch == Arch::Unsupported {
        analysis.warnings.push("Esta arquitetura não tem desmontagem embutida. O Ghidra pode suportá-la.".into());
    }
    if image.native.arch == Arch::Arm {
        analysis
            .warnings
            .push("Em ARM de 32 bits o app mostra o código, mas não calcula as referências cruzadas.".into());
    }
    analysis.strings = found;
    analysis.functions = code.functions;
    analysis.xrefs = code.xrefs;
    analysis.sections = image.sections;
    analysis.imports = image.imports;
    analysis.exports = image.exports;
    analysis.facts = image.facts;
    analysis.protections = image.protections;
    analysis.warnings.extend(image.warnings);
    if let Some(origin) = origin(analysis) {
        analysis.facts.insert(1.min(analysis.facts.len()), origin);
    }
    analysis.native = Some(image.native);
}

/// Linguagem, compilador ou empacotador reconhecido por marcas no arquivo.
fn origin(analysis: &Analysis) -> Option<Fact> {
    let data = &analysis.bytes;
    let section = |name: &str| analysis.sections.iter().any(|s| s.name.starts_with(name));
    let library = |name: &str| analysis.imports.iter().any(|i| i.library.to_lowercase().starts_with(name));
    let text = |needle: &str| analysis.strings.iter().any(|s| s.value.contains(needle));
    let (value, help) = if section("UPX") {
        ("UPX (compactado)", "Descompacte uma cópia com \"upx -d\" e abra o resultado para ver o código real.")
    } else if find(&data[data.len().saturating_sub(8192)..], b"MEI\x0c\x0b\x0a\x0b\x0e", 0).is_some() {
        (
            "Python (PyInstaller)",
            "O programa é Python empacotado. O pyinstxtractor extrai os .pyc; o código nativo aqui é só o carregador.",
        )
    } else if text("Nullsoft") {
        ("Instalador NSIS", "É um instalador. O 7-Zip costuma abrir e mostrar os arquivos de dentro.")
    } else if text("Inno Setup") {
        ("Instalador Inno Setup", "É um instalador. O innoextract mostra os arquivos de dentro.")
    } else if text("AutoIt v3") || text("AU3!EA06") {
        ("AutoIt", "Script AutoIt compilado. Existem extratores que recuperam o script.")
    } else if analysis.kind == Kind::Dotnet {
        (".NET (C#, VB ou F#)", "Use o ILSpy na página Código: o resultado fica muito próximo do C# original.")
    } else if section(".go.buildinfo") || section(".gopclntab") || text("Go build ID") || text("runtime.gopanic") {
        ("Go", "O binário inclui o runtime do Go, por isso há milhares de funções que não são do autor.")
    } else if text("/rustc/") || text("rust_begin_unwind") || text("RUST_BACKTRACE") {
        ("Rust", "Boa parte das funções vem da biblioteca padrão do Rust.")
    } else if text("Embarcadero") || text("SOFTWARE\\Borland\\Delphi") {
        ("Delphi / C++ Builder", "")
    } else if library("msvbvm") {
        ("Visual Basic 6", "")
    } else if text("Mingw-w64") || text("mingw-w64") {
        ("C/C++ (MinGW)", "")
    } else if text("GCC: (") {
        ("C/C++ (GCC)", "")
    } else if text("clang version") {
        ("C/C++ (Clang)", "")
    } else if library("vcruntime") || library("msvcr") || library("api-ms-win-crt") || text("Microsoft Visual C++") {
        ("C/C++ (Visual Studio)", "")
    } else {
        return None;
    };
    Some(Fact { help: help.into(), ..Fact::new("Feito com", value) })
}

fn archive(analysis: &mut Analysis, min: usize) -> Result<()> {
    let bytes = std::mem::take(&mut analysis.bytes);
    let mut archive = android::open(&bytes)?;
    let (entries, map) = android::contents(&mut archive);
    analysis.map = map;
    let has = |name: &str| entries.iter().any(|e| e.name == name);
    let names = android::dex_names(&entries);
    analysis.kind = if has("AndroidManifest.xml") {
        Kind::Apk
    } else if !names.is_empty() {
        Kind::Dex
    } else if entries.iter().any(|e| e.name.ends_with(".class")) {
        Kind::Jar
    } else {
        Kind::Zip
    };

    let mut loaded = Vec::new();
    for name in names {
        match android::read(&mut archive, &name) {
            Ok(data) => match Dex::parse(name.clone(), data) {
                Some(dex) => loaded.push(dex),
                None => analysis.warnings.push(format!("{name} não pôde ser lido como DEX.")),
            },
            Err(error) => analysis.warnings.push(error.to_string()),
        }
    }
    let mut extra = Vec::new();
    if has("resources.arsc") {
        if let Ok(data) = android::read(&mut archive, "resources.arsc") {
            let pool = android::axml::string_pool(&data, 12).unwrap_or_default();
            extra.extend(pool.into_iter().filter(|v| v.len() >= min).map(|value| (value, "Recursos")));
        }
    }
    let flutter = entries.iter().any(|e| e.name.ends_with("/libflutter.so"));
    let react = has("assets/index.android.bundle");
    let unity = entries.iter().any(|e| e.name.ends_with("/libil2cpp.so"));
    if has("AndroidManifest.xml") {
        let manifest = android::read(&mut archive, "AndroidManifest.xml")?;
        analysis.package = android::package(&bytes, &manifest, entries.clone(), &mut analysis.facts);
        if analysis.package.is_none() {
            analysis.warnings.push("O AndroidManifest.xml não pôde ser decodificado. O Apktool pode conseguir.".into());
        }
    }
    if analysis.package.is_none() {
        analysis.package = Some(android::Package { entries, ..android::Package::default() });
    }
    let framework = [
        (flutter, "Flutter", "A lógica fica em libapp.so (Dart compilado), não no DEX."),
        (react, "React Native", "A lógica fica em assets/index.android.bundle (JavaScript ou Hermes)."),
        (unity, "Unity (IL2CPP)", "A lógica do jogo fica em libil2cpp.so, compilada de C#."),
    ];
    for (present, name, help) in framework {
        if present {
            analysis.facts.insert(0, Fact { help: help.into(), ..Fact::new("Feito com", name) });
        }
    }
    drop(archive);
    analysis.bytes = bytes;
    bytecode(analysis, loaded, min);
    analysis.strings.extend(extra.into_iter().map(|(value, source)| Text {
        key: None,
        offset: None,
        category: strings::categorize(&value),
        value,
        source: source.into(),
    }));
    Ok(())
}

fn bytecode(analysis: &mut Analysis, files: Vec<Dex>, min: usize) {
    // O mesmo método pode ser citado em vários DEX; todos apontam para um id só.
    let mut ids: HashMap<(&str, &str, &str), u64> = HashMap::new();
    for (d, file) in files.iter().enumerate() {
        for (m, method) in file.methods.iter().enumerate().filter(|(_, m)| m.defined) {
            ids.entry((&method.class, &method.name, &method.signature)).or_insert(dex::method_id(d, m));
        }
    }
    let parents: HashMap<&str, &str> =
        files.iter().flat_map(|f| &f.classes).map(|(class, parent)| (class.as_str(), parent.as_str())).collect();
    // Chamada a método herdado cita a classe do app; quem importa é a classe que o define de fato.
    let mut owners: HashMap<u64, &str> = HashMap::new();
    let mut canonical: Vec<Vec<u64>> = Vec::new();
    for (d, file) in files.iter().enumerate() {
        let mut row = Vec::with_capacity(file.methods.len());
        for (m, method) in file.methods.iter().enumerate() {
            let mut class = method.class.as_str();
            for _ in 0..64 {
                if ids.contains_key(&(class, &method.name, &method.signature)) {
                    break;
                }
                let Some(parent) = parents.get(class) else { break };
                class = parent;
            }
            let own = dex::method_id(d, m);
            let id = *ids.entry((class, &method.name, &method.signature)).or_insert(own);
            if id == own && !method.defined {
                owners.insert(id, class);
            }
            row.push(id);
        }
        canonical.push(row);
    }
    let mut refs = Vec::new();
    for (d, file) in files.iter().enumerate() {
        file.refs(d, |m| canonical[d][m], &mut refs);
        for (m, method) in file.methods.iter().enumerate() {
            let id = dex::method_id(d, m);
            if method.defined {
                let size = method.code.map_or(0, |(_, units)| units as u64 * 2);
                analysis.functions.push(Function {
                    id,
                    name: method.name.clone(),
                    group: dex::pretty_type(&method.class),
                    size,
                    origin: if method.access & 0x100 != 0 { "nativo (JNI)" } else { "DEX" },
                    thunk: false,
                });
            } else if let Some(class) = owners.get(&id) {
                analysis.imports.push(Import { id, library: dex::pretty_type(class), name: method.name.clone() });
            }
        }
        for (s, value) in file.strings.iter().enumerate() {
            if value.chars().count() >= min.min(4) && analysis.strings.len() < strings::MAX_STRINGS {
                analysis.strings.push(Text {
                    key: Some(dex::string_id(d, s)),
                    offset: None,
                    category: strings::categorize(value),
                    value: value.clone(),
                    source: file.name.clone(),
                });
            }
        }
    }
    analysis.xrefs = Xrefs::new(refs);
    if !files.is_empty() {
        let classes: usize = files.iter().map(|f| f.classes.len()).sum();
        analysis.facts.push(Fact::new("Classes", format!("{classes} em {} arquivo(s) DEX", files.len())));
    }
    analysis.dex_ids = canonical;
    analysis.dex = files;
}

/// Divide o arquivo em fatias iguais; é o que desenha a faixa de navegação da interface.
fn build_map(analysis: &mut Analysis) {
    let total = analysis.bytes.len() as u64;
    let count = MAP_CELLS.min(total);
    let entries = std::mem::take(&mut analysis.map);
    let mut sections: Vec<&Section> = analysis.sections.iter().filter(|s| s.size > 0).collect();
    sections.sort_by_key(|s| s.offset);
    let cells = (0..count)
        .map(|i| {
            let (start, end) = (total * i / count, total * (i + 1) / count);
            let middle = u64::midpoint(start, end);
            let (area, name) = if entries.is_empty() {
                sections
                    .iter()
                    .find(|s| middle >= s.offset && middle < s.offset + s.size)
                    .map_or((Area::Other, "fora das seções".into()), |s| (s.area, s.name.clone()))
            } else {
                let at = entries.partition_point(|e| e.offset <= middle);
                at.checked_sub(1)
                    .map_or((Area::Other, "início".into()), |i| (entries[i].area, entries[i].name.clone()))
            };
            // Amostra limitada: o mapa precisa ser rápido mesmo em arquivos grandes.
            let sample = &analysis.bytes[start as usize..(start + (end - start).min(65_536)) as usize];
            MapCell { offset: start, entropy: entropy(sample), area, name }
        })
        .collect();
    analysis.map = cells;
}
