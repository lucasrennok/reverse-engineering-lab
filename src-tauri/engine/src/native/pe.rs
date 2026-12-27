use super::{date, demangle, Image, Start, Symbol};
use crate::bytes::{entropy, find, hex, u16_at, u32_at};
use crate::error::{AppError, Result};
use crate::model::{Arch, Area, Export, Fact, Import, Native, Section};
use goblin::pe::{options::ParseOptions, PE};
use md5::{Digest, Md5};

const SECURITY_DIRECTORY: usize = 4;
const CLR_DIRECTORY: usize = 14;

pub fn parse(data: &[u8]) -> Result<Image> {
    let mut options = ParseOptions::default();
    options.parse_attribute_certificates = false;
    options.parse_tls_data = false;
    options.parse_resources = false;
    let mut warnings = Vec::new();
    let pe = PE::parse_with_opts(data, &options).or_else(|first| {
        // Arquivos compactados ou adulterados costumam quebrar só a tabela de importações.
        let mut relaxed = options;
        relaxed.parse_imports = false;
        relaxed.parse_mode = goblin::options::ParseMode::Permissive;
        let pe = PE::parse_with_opts(data, &relaxed).map_err(|error| {
            AppError::new("Abrir arquivo", "O cabeçalho deste executável está danificado").detail(error)
        })?;
        warnings.push(format!("A tabela de importações não pôde ser lida: {first}"));
        Ok::<_, AppError>(pe)
    })?;

    let coff = pe.header.coff_header;
    let base = pe.image_base;
    let (arch, arch_name) = match coff.machine {
        0x8664 => (Arch::X86, "x86-64"),
        0x14c => (Arch::X86, "x86 (32 bits)"),
        0xaa64 => (Arch::Arm64, "ARM64"),
        0x1c0 | 0x1c4 => (Arch::Arm, "ARM (32 bits)"),
        _ => (Arch::Unsupported, "Desconhecida"),
    };
    let sections: Vec<Section> = pe.sections.iter().map(|s| section(data, base, s)).collect();
    let mut image = Image {
        native: Native {
            bits: if pe.is_64 { 64 } else { 32 },
            arch,
            base,
            entry: (pe.entry != 0).then_some(base + u64::from(pe.entry)),
        },
        sections,
        warnings,
        ..Image::default()
    };

    for item in &pe.imports {
        let name = if item.name.starts_with("ORDINAL") || item.name.is_empty() {
            format!("#{}", item.ordinal)
        } else {
            demangle(&item.name)
        };
        image.imports.push(Import { id: base + item.offset as u64, library: item.dll.to_string(), name });
    }
    for item in pe.exports.iter().filter(|e| e.rva != 0 && e.reexport.is_none()) {
        let name = item.name.map_or_else(|| "(sem nome)".into(), demangle);
        let va = base + item.rva as u64;
        image.exports.push(Export { id: va, name: name.clone() });
        if image.sections.iter().any(|s| s.executable() && s.contains(va)) {
            image.starts.push(Start { va, size: 0, origin: "exportação" });
            image.symbols.push(Symbol { va, name, size: 0 });
        }
    }

    let optional = pe.header.optional_header;
    let directory = |index: usize| -> Option<(u32, u32)> {
        let entry = optional.as_ref()?.data_directories.data_directories.get(index)?;
        let (_, dir) = entry.as_ref()?;
        (dir.virtual_address != 0 && dir.size != 0).then_some((dir.virtual_address, dir.size))
    };
    image.dotnet = directory(CLR_DIRECTORY).is_some();
    if arch == Arch::X86 && pe.is_64 {
        if let Some((rva, size)) = directory(3) {
            exception_starts(data, base, rva, size, &mut image);
        }
    }

    let flags = optional.map_or(0, |o| o.windows_fields.dll_characteristics);
    let subsystem = optional.map_or(0, |o| o.windows_fields.subsystem);
    let signature = directory(SECURITY_DIRECTORY);
    let kind = if coff.characteristics & 0x2000 != 0 {
        "Biblioteca (DLL)"
    } else {
        match subsystem {
            1 => "Driver do Windows",
            2 => "Programa com janela",
            3 => "Programa de terminal",
            10..=13 => "Aplicação EFI",
            _ => "Executável",
        }
    };
    image.facts = vec![
        Fact::new("Tipo", kind),
        Fact::new("Arquitetura", arch_name),
        Fact::new("Endereço base", format!("0x{base:x}")),
    ];
    let stamp = coff.time_date_stamp;
    image.facts.push(Fact {
        help: "Gravada pelo compilador. Pode ser falsificada ou, em builds reprodutíveis, ser só um hash.".into(),
        ..Fact::new("Data de compilação", if stamp == 0 { "Não informada".into() } else { date(u64::from(stamp)) })
    });
    for (key, label) in [
        ("CompanyName", "Empresa"),
        ("ProductName", "Produto"),
        ("FileDescription", "Descrição"),
        ("FileVersion", "Versão"),
        ("OriginalFilename", "Nome original"),
    ] {
        if let Some(value) = version_text(data, &image.sections, key) {
            image.facts.push(Fact::new(label, value));
        }
    }
    if !pe.imports.is_empty() {
        image.facts.push(Fact {
            help: "Hash da lista de importações. Programas da mesma família costumam ter o mesmo.".into(),
            ..Fact::new("Imphash", imphash(&pe))
        });
    }
    let raw_end =
        pe.sections.iter().map(|s| u64::from(s.pointer_to_raw_data) + u64::from(s.size_of_raw_data)).max().unwrap_or(0);
    let signature_size = signature.map_or(0, |(_, size)| u64::from(size));
    let overlay = (data.len() as u64).saturating_sub(raw_end).saturating_sub(signature_size);
    if raw_end > 0 && overlay > 512 {
        image.facts.push(Fact {
            help: format!(
                "Dados depois do fim do executável, a partir de 0x{raw_end:x}. Instaladores guardam arquivos aqui."
            ),
            ..Fact::new("Dados anexados (overlay)", format!("{overlay} bytes"))
        });
    }

    image.protections = vec![
        Fact::check("ASLR", flags & 0x40 != 0, "Carrega o programa em endereços aleatórios, o que dificulta ataques."),
        Fact::check("DEP / NX", flags & 0x100 != 0, "Impede executar código em áreas de dados."),
        Fact::check("Control Flow Guard", flags & 0x4000 != 0, "Verifica o destino de chamadas indiretas."),
        Fact {
            help: "Só indica que existe uma assinatura no arquivo. O app não confere se ela é válida; use Propriedades > Assinaturas Digitais no Windows.".into(),
            ..Fact::check("Assinatura digital", signature.is_some(), "")
        },
    ];
    if let Some((offset, size)) = signature {
        let names = certificate_names(data, offset as usize, size as usize);
        if !names.is_empty() {
            image.facts.push(Fact::new("Nomes no certificado", names.join(", ")));
        }
    }
    Ok(image)
}

fn section(data: &[u8], base: u64, s: &goblin::pe::section_table::SectionTable) -> Section {
    let name = s.name().unwrap_or("?").to_string();
    let offset = u64::from(s.pointer_to_raw_data).min(data.len() as u64);
    let size = u64::from(s.size_of_raw_data).min(data.len() as u64 - offset);
    let flags = s.characteristics;
    let bit = |mask: u32, letter: char| if flags & mask != 0 { letter } else { '-' };
    let perms: String = [bit(0x4000_0000, 'r'), bit(0x8000_0000, 'w'), bit(0x2000_0000, 'x')].iter().collect();
    let area = match name.as_str() {
        ".rsrc" => Area::Resource,
        ".idata" => Area::Import,
        _ if flags & 0x2000_0000 != 0 => Area::Code,
        ".rdata" | ".data" | ".pdata" | ".xdata" => Area::Data,
        _ => Area::Other,
    };
    Section {
        va: base + u64::from(s.virtual_address),
        vsize: u64::from(s.virtual_size),
        entropy: entropy(&data[offset as usize..(offset + size) as usize]),
        name,
        offset,
        size,
        perms,
        area,
    }
}

/// A tabela de exceções lista início e fim de quase toda função em x64.
fn exception_starts(data: &[u8], base: u64, rva: u32, size: u32, image: &mut Image) {
    let Some(start) = image.offset_of(base + u64::from(rva)) else {
        return;
    };
    for at in (start..start.saturating_add(size as usize)).step_by(12) {
        let (Some(begin), Some(end), Some(unwind)) = (u32_at(data, at), u32_at(data, at + 4), u32_at(data, at + 8))
        else {
            break;
        };
        if begin == 0 || end <= begin {
            continue;
        }
        // Entradas encadeadas são pedaços de outra função, não um começo.
        let chained = image
            .offset_of(base + u64::from(unwind))
            .and_then(|o| data.get(o))
            .is_some_and(|flags| (flags >> 3) & 4 != 0);
        if !chained {
            image.starts.push(Start {
                va: base + u64::from(begin),
                size: u64::from(end - begin),
                origin: "tabela de exceções",
            });
        }
    }
}

fn imphash(pe: &PE) -> String {
    let list: Vec<String> = pe
        .imports
        .iter()
        .map(|item| {
            let dll = item.dll.to_lowercase();
            let dll = [".dll", ".ocx", ".sys"].iter().find_map(|ext| dll.strip_suffix(ext)).unwrap_or(&dll);
            let name = if item.name.starts_with("ORDINAL") {
                format!("ord{}", item.ordinal)
            } else {
                item.name.to_lowercase()
            };
            format!("{dll}.{name}")
        })
        .collect();
    hex(&Md5::digest(list.join(",")))
}

/// Campo do bloco VERSIONINFO, guardado como UTF-16 na seção de recursos.
fn version_text(data: &[u8], sections: &[Section], key: &str) -> Option<String> {
    let rsrc = sections.iter().find(|s| s.name == ".rsrc")?;
    let area = data.get(rsrc.offset as usize..(rsrc.offset + rsrc.size) as usize)?;
    let mut needle: Vec<u8> = key.encode_utf16().flat_map(u16::to_le_bytes).collect();
    needle.extend([0, 0]);
    let mut at = find(area, &needle, 0)? + needle.len();
    while u16_at(area, at)? == 0 {
        at += 2;
    }
    let units: Vec<u16> =
        (at..).step_by(2).map_while(|i| u16_at(area, i).filter(|&unit| unit != 0)).take(200).collect();
    let text = String::from_utf16(&units).ok()?.trim().to_string();
    // Campo vazio faz a leitura cair no cabeçalho do próximo; texto real não tem controles.
    (text.chars().count() > 1 && !text.chars().any(char::is_control)).then_some(text)
}

/// Nomes comuns (CN) que aparecem no certificado, sem validar a cadeia.
pub fn certificate_names(data: &[u8], offset: usize, size: usize) -> Vec<String> {
    let Some(area) = data.get(offset..offset.saturating_add(size).min(data.len())) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut at = 0;
    while let Some(found) = find(area, &[0x06, 0x03, 0x55, 0x04, 0x03], at) {
        at = found + 5;
        let (Some(&tag), Some(&len)) = (area.get(at), area.get(at + 1)) else {
            break;
        };
        if !matches!(tag, 0x0c | 0x13 | 0x14 | 0x16) || len >= 0x80 {
            continue;
        }
        if let Some(raw) = area.get(at + 2..at + 2 + len as usize) {
            let name = String::from_utf8_lossy(raw).into_owned();
            if !names.contains(&name) && names.len() < 6 {
                names.push(name);
            }
        }
    }
    names
}
