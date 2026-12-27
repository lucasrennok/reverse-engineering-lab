use super::{demangle, Image, Start, Symbol};
use crate::bytes::{entropy, i32_at, u32_at};
use crate::error::{AppError, Result};
use crate::model::{Arch, Area, Export, Fact, Import, Native, Section};
use goblin::elf::{header, program_header as ph, section_header as sh, sym, Elf};
use std::collections::HashSet;

pub fn parse(data: &[u8]) -> Result<Image> {
    let elf = Elf::parse(data)
        .map_err(|error| AppError::new("Abrir arquivo", "O cabeçalho deste ELF está danificado").detail(error))?;
    let (arch, arch_name) = match elf.header.e_machine {
        header::EM_X86_64 => (Arch::X86, "x86-64"),
        header::EM_386 => (Arch::X86, "x86 (32 bits)"),
        header::EM_AARCH64 => (Arch::Arm64, "ARM64"),
        header::EM_ARM => (Arch::Arm, "ARM (32 bits)"),
        header::EM_RISCV => (Arch::Unsupported, "RISC-V"),
        header::EM_MIPS => (Arch::Unsupported, "MIPS"),
        _ => (Arch::Unsupported, "Desconhecida"),
    };
    let arch = if elf.little_endian { arch } else { Arch::Unsupported };
    let base =
        elf.program_headers.iter().filter(|p| p.p_type == ph::PT_LOAD).map(|p| p.p_vaddr & !0xfff).min().unwrap_or(0);
    let mut image = Image {
        native: Native {
            bits: if elf.is_64 { 64 } else { 32 },
            arch,
            base,
            entry: (elf.entry != 0).then_some(elf.entry),
        },
        ..Image::default()
    };
    image.sections = sections(data, &elf);
    if elf.section_headers.is_empty() {
        image.warnings.push("A tabela de seções foi removida; o app usou os segmentos de carga.".into());
    }

    symbols(&elf, arch, &mut image);
    imports(&elf, &mut image);
    if let Some(table) = image.sections.iter().find(|s| s.name == ".eh_frame_hdr") {
        let (offset, va) = (table.offset as usize, table.va);
        frame_starts(data, offset, va, &mut image);
    }

    let pie = elf.header.e_type == header::ET_DYN;
    let kind = match elf.header.e_type {
        header::ET_REL => "Objeto ou módulo (relocável)",
        header::ET_CORE => "Despejo de memória",
        header::ET_DYN if elf.interpreter.is_none() => "Biblioteca compartilhada",
        _ => "Executável",
    };
    let stripped = elf.syms.is_empty();
    image.facts = vec![
        Fact::new("Tipo", kind),
        Fact::new("Arquitetura", arch_name),
        Fact::new("Ligação", if elf.dynamic.is_some() { "Dinâmica" } else { "Estática" }),
        Fact {
            help: "Sem símbolos, as funções aparecem com nomes automáticos (sub_...).".into(),
            ..Fact::new("Símbolos", if stripped { "Removidos (stripped)" } else { "Presentes" })
        },
    ];
    if let Some(path) = elf.interpreter {
        image.facts.push(Fact::new("Carregador", path));
    }
    if let Some(name) = elf.soname {
        image.facts.push(Fact::new("Nome da biblioteca", name));
    }
    if !elf.libraries.is_empty() {
        image.facts.push(Fact::new("Depende de", elf.libraries.join(", ")));
    }

    let stack = elf.program_headers.iter().find(|p| p.p_type == ph::PT_GNU_STACK);
    let relro = elf.program_headers.iter().any(|p| p.p_type == ph::PT_GNU_RELRO);
    let bind_now = elf.dynamic.as_ref().is_some_and(|d| {
        d.dyns.iter().any(|e| {
            e.d_tag == goblin::elf::dynamic::DT_BIND_NOW
                || (e.d_tag == goblin::elf::dynamic::DT_FLAGS && e.d_val & 8 != 0)
                || (e.d_tag == goblin::elf::dynamic::DT_FLAGS_1 && e.d_val & 1 != 0)
        })
    });
    let canary = image.imports.iter().any(|i| i.name == "__stack_chk_fail")
        || image.symbols.iter().any(|s| s.name == "__stack_chk_fail");
    image.protections = vec![
        Fact::check("PIE", pie, "Permite carregar em endereços aleatórios (ASLR)."),
        Fact::check("NX", stack.is_some_and(|p| p.p_flags & ph::PF_X == 0), "Impede executar código na pilha."),
        Fact::check("Canário de pilha", canary, "Detecta estouro de buffer antes de a função retornar."),
        Fact {
            value: match (relro, bind_now) {
                (true, true) => "Completo",
                (true, false) => "Parcial",
                _ => "Ausente",
            }
            .into(),
            ..Fact::check("RELRO", relro, "Protege contra escrita a tabela de funções importadas (GOT).")
        },
    ];
    Ok(image)
}

fn sections(data: &[u8], elf: &Elf) -> Vec<Section> {
    let clamp = |offset: u64, size: u64| {
        let offset = offset.min(data.len() as u64);
        (offset, size.min(data.len() as u64 - offset))
    };
    let slice = |offset: u64, size: u64| &data[offset as usize..(offset + size) as usize];
    let mut out: Vec<Section> = Vec::new();
    for s in &elf.section_headers {
        if s.sh_type == sh::SHT_NULL || s.sh_size == 0 {
            continue;
        }
        let name = elf.shdr_strtab.get_at(s.sh_name).unwrap_or("?").to_string();
        let raw = if s.sh_type == sh::SHT_NOBITS { 0 } else { s.sh_size };
        let (offset, size) = clamp(s.sh_offset, raw);
        let flag = |mask: u32, letter: char| {
            if s.sh_flags & u64::from(mask) != 0 {
                letter
            } else {
                '-'
            }
        };
        let area = if s.sh_flags & u64::from(sh::SHF_EXECINSTR) != 0 {
            Area::Code
        } else if name.starts_with(".got") || name.starts_with(".rel") || name.starts_with(".dyn") {
            Area::Import
        } else if name.starts_with(".rodata") || name.starts_with(".data") {
            Area::Data
        } else {
            Area::Other
        };
        // `.tbss` não ocupa memória própria e esconderia a seção seguinte.
        let tls_empty = s.sh_type == sh::SHT_NOBITS && s.sh_flags & u64::from(sh::SHF_TLS) != 0;
        out.push(Section {
            name,
            va: s.sh_addr,
            vsize: if s.sh_addr == 0 || tls_empty { 0 } else { s.sh_size },
            offset,
            size,
            perms: [flag(sh::SHF_ALLOC, 'r'), flag(sh::SHF_WRITE, 'w'), flag(sh::SHF_EXECINSTR, 'x')].iter().collect(),
            entropy: entropy(slice(offset, size)),
            area,
        });
    }
    if out.is_empty() {
        for p in elf.program_headers.iter().filter(|p| p.p_type == ph::PT_LOAD) {
            let (offset, size) = clamp(p.p_offset, p.p_filesz);
            let flag = |mask: u32, letter: char| if p.p_flags & mask != 0 { letter } else { '-' };
            out.push(Section {
                name: format!("segmento {}", out.len()),
                va: p.p_vaddr,
                vsize: p.p_memsz,
                offset,
                size,
                perms: [flag(ph::PF_R, 'r'), flag(ph::PF_W, 'w'), flag(ph::PF_X, 'x')].iter().collect(),
                entropy: entropy(slice(offset, size)),
                area: if p.is_executable() { Area::Code } else { Area::Data },
            });
        }
    }
    // Seções sem endereço ficam por último para não capturar buscas por endereço.
    out.sort_by_key(|s| (s.va == 0, s.va, s.offset));
    out
}

fn symbols(elf: &Elf, arch: Arch, image: &mut Image) {
    let mut seen = HashSet::new();
    let tables = [(&elf.syms, &elf.strtab, false), (&elf.dynsyms, &elf.dynstrtab, true)];
    for (table, names, dynamic) in tables {
        for symbol in table.iter() {
            let Some(raw) = names.get_at(symbol.st_name).filter(|n| !n.is_empty()) else {
                continue;
            };
            if symbol.st_shndx == sh::SHN_UNDEF as usize || symbol.st_value == 0 {
                continue;
            }
            let function = matches!(symbol.st_type(), sym::STT_FUNC | sym::STT_GNU_IFUNC);
            // Em ARM de 32 bits, o bit 0 marca código Thumb.
            let va = if arch == Arch::Arm && function { symbol.st_value & !1 } else { symbol.st_value };
            if dynamic {
                image.exports.push(Export { id: va, name: demangle(raw) });
            }
            if !function || !seen.insert(va) {
                continue;
            }
            image.symbols.push(Symbol { va, name: demangle(raw), size: symbol.st_size });
            image.starts.push(Start { va, size: symbol.st_size, origin: "símbolo" });
        }
    }
}

/// Liga cada importação ao espaço da GOT que as instruções realmente acessam.
fn imports(elf: &Elf, image: &mut Image) {
    let mut found = HashSet::new();
    for reloc in elf.pltrelocs.iter().chain(elf.dynrelas.iter()).chain(elf.dynrels.iter()) {
        let Some(symbol) = elf.dynsyms.get(reloc.r_sym).filter(|s| s.st_shndx == 0) else {
            continue;
        };
        let name = elf.dynstrtab.get_at(symbol.st_name).unwrap_or("");
        if name.is_empty() || !found.insert(reloc.r_offset) {
            continue;
        }
        let library = elf
            .versym
            .as_ref()
            .zip(elf.verneed.as_ref())
            .and_then(|(versions, needs)| {
                let version = versions.get_at(reloc.r_sym)?.version();
                needs.iter().find_map(|need| {
                    need.iter()
                        .any(|aux| aux.vna_other == version)
                        .then(|| elf.dynstrtab.get_at(need.vn_file))
                        .flatten()
                })
            })
            .unwrap_or("");
        image.imports.push(Import { id: reloc.r_offset, library: library.to_string(), name: demangle(name) });
    }
}

/// Tabela de busca do `.eh_frame_hdr`: início e tamanho das funções mesmo sem símbolos.
fn frame_starts(data: &[u8], offset: usize, va: u64, image: &mut Image) {
    // Versão 1, ponteiro pcrel/sdata4, contagem udata4, tabela datarel/sdata4: o único layout usado na prática.
    if data.get(offset..offset + 4) != Some(&[1, 0x1b, 0x03, 0x3b]) {
        return;
    }
    let count = u32_at(data, offset + 8).unwrap_or(0) as usize;
    for index in 0..count.min(2_000_000) {
        let at = offset + 12 + index * 8;
        let (Some(start), Some(frame)) = (i32_at(data, at), i32_at(data, at + 4)) else {
            break;
        };
        let frame_va = va.wrapping_add_signed(i64::from(frame));
        let size = image.offset_of(frame_va).and_then(|o| u32_at(data, o + 12)).unwrap_or(0);
        image.starts.push(Start {
            va: va.wrapping_add_signed(i64::from(start)),
            size: u64::from(size),
            origin: "tabela de exceções",
        });
    }
}
