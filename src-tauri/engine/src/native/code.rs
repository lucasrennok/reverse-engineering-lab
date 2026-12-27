//! Descoberta de funções, referências cruzadas e desmontagem.

use super::Image;
use crate::model::{Arch, Function, RefKind, Section, Xref, Xrefs};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, OpKind};
use std::collections::{BTreeMap, HashMap};
use yaxpeax_arch::{Decoder as _, U8Reader};

pub struct Code {
    pub functions: Vec<Function>,
    pub xrefs: Xrefs,
}

struct Known {
    size: u64,
    origin: &'static str,
}

pub fn discover(data: &[u8], image: &Image) -> Code {
    let executable: Vec<&Section> =
        image.sections.iter().filter(|s| s.executable() && s.size > 0 && s.va != 0).collect();
    let mut refs = Vec::new();
    for section in &executable {
        let bytes = &data[section.offset as usize..(section.offset + section.size) as usize];
        match image.native.arch {
            Arch::X86 => sweep_x86(bytes, section.va, image, &mut refs),
            Arch::Arm64 => sweep_arm64(bytes, section.va, image, &mut refs),
            _ => {}
        }
    }

    let in_code = |va: u64| executable.iter().any(|s| s.contains(va));
    let mut known: BTreeMap<u64, Known> = BTreeMap::new();
    for start in image.starts.iter().filter(|s| in_code(s.va)) {
        let entry = known.entry(start.va).or_insert(Known { size: 0, origin: start.origin });
        entry.size = entry.size.max(start.size);
    }
    if let Some(entry) = image.native.entry.filter(|&e| in_code(e) && !image.dotnet) {
        known.entry(entry).or_insert(Known { size: 0, origin: "ponto de entrada" });
    }
    // Alvo de `call` vira função, a menos que caia no meio de uma já delimitada.
    let ranges: Vec<(u64, u64)> = known.iter().filter(|(_, k)| k.size > 0).map(|(&va, k)| (va, k.size)).collect();
    let inside = |va: u64| {
        let at = ranges.partition_point(|&(start, _)| start <= va);
        at > 0 && va != ranges[at - 1].0 && va - ranges[at - 1].0 < ranges[at - 1].1
    };
    for call in refs.iter().filter(|x| x.kind == RefKind::Call) {
        if in_code(call.to) && !inside(call.to) {
            known.entry(call.to).or_insert(Known { size: 0, origin: "alvo de chamada" });
        }
    }

    // A .plt é descrita como uma função só, mas cada fatia de 16 bytes chama uma importação diferente.
    for section in executable.iter().filter(|s| s.name.starts_with(".plt")) {
        known.retain(|&va, _| !section.contains(va));
        known.extend(
            (section.va..section.va + section.size).step_by(16).map(|va| (va, Known { size: 16, origin: "ponte" })),
        );
    }

    let names: HashMap<u64, &str> = image.symbols.iter().map(|s| (s.va, s.name.as_str())).collect();
    let slots: HashMap<u64, &str> = image.imports.iter().map(|i| (i.id, i.name.as_str())).collect();
    if image.native.arch == Arch::X86 {
        // Compiladores enfileiram pontes "jmp [importação]"; nem todas são chamadas diretamente.
        let mut previous = 0;
        for jump in refs.iter().filter(|x| slots.contains_key(&x.to)) {
            let Some(at) = image.offset_of(jump.from).filter(|&o| data.get(o..o + 2) == Some(&[0xff, 0x25])) else {
                continue;
            };
            let padded = at > 0 && matches!(data[at - 1], 0xcc | 0x90 | 0x00);
            let in_row = previous != 0 && jump.from - previous <= 8;
            if (padded || in_row || known.contains_key(&jump.from)) && !inside(jump.from) {
                known.insert(jump.from, Known { size: 6, origin: "ponte" });
                previous = jump.from;
            }
        }
    }
    let starts: Vec<u64> = known.keys().copied().collect();
    let mut functions = Vec::with_capacity(starts.len());
    for (index, (&va, info)) in known.iter().enumerate() {
        let Some(section) = executable.iter().find(|s| s.contains(va)) else {
            continue;
        };
        let limit = (section.va + section.size).min(starts.get(index + 1).copied().unwrap_or(u64::MAX));
        let room = limit.saturating_sub(va);
        if room == 0 {
            continue;
        }
        let size = if info.size > 0 { info.size.min(room) } else { room };
        let thunk = (size <= 32).then(|| thunk_target(data, image, va, &slots)).flatten();
        let name = match (names.get(&va), thunk) {
            (Some(name), _) => (*name).to_string(),
            (None, Some(import)) => import.to_string(),
            (None, None) if image.native.entry == Some(va) => "entrada".into(),
            _ => format!("sub_{va:x}"),
        };
        functions.push(Function {
            id: va,
            name,
            group: section.name.clone(),
            size,
            origin: info.origin,
            thunk: thunk.is_some(),
        });
    }

    // Saltos dentro da própria função não dizem nada sobre quem usa quem.
    let owner = |va: u64| {
        let at = functions.partition_point(|f: &Function| f.id <= va);
        at.checked_sub(1).map(|i| functions[i].id)
    };
    refs.retain(|x| x.kind != RefKind::Jump || owner(x.from) != owner(x.to));
    Code { functions, xrefs: Xrefs::new(refs) }
}

fn thunk_target<'a>(data: &[u8], image: &Image, va: u64, slots: &HashMap<u64, &'a str>) -> Option<&'a str> {
    let offset = image.offset_of(va)?;
    if image.native.arch == Arch::Arm64 {
        // adrp x16, página; ldr x17, [x16, deslocamento]; ...; br x17
        let mut refs = Vec::new();
        sweep_arm64(data.get(offset..offset + 16)?, va, image, &mut refs);
        return refs.iter().find_map(|x| slots.get(&x.to).copied());
    }
    if image.native.arch != Arch::X86 {
        return None;
    }
    let code = data.get(offset..(offset + 16).min(data.len()))?;
    let mut decoder = Decoder::with_ip(image.native.bits, code, va, DecoderOptions::NONE);
    for _ in 0..2 {
        let instruction = decoder.decode();
        if instruction.flow_control() == FlowControl::IndirectBranch {
            return slots.get(&memory_target(&instruction)?).copied();
        }
    }
    None
}

/// Endereço fixo acessado pela instrução, quando existe.
fn memory_target(instruction: &Instruction) -> Option<u64> {
    if !(0..instruction.op_count()).any(|i| instruction.op_kind(i) == OpKind::Memory) {
        return None;
    }
    if instruction.is_ip_rel_memory_operand() {
        return Some(instruction.ip_rel_memory_address());
    }
    let displacement = instruction.memory_displacement64();
    (instruction.memory_base() == iced_x86::Register::None && displacement > 0xffff).then_some(displacement)
}

fn sweep_x86(code: &[u8], va: u64, image: &Image, refs: &mut Vec<Xref>) {
    let mapped = |target: u64| image.sections.iter().find(|s| s.va != 0 && s.contains(target));
    let mut decoder = Decoder::with_ip(image.native.bits, code, va, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            continue;
        }
        let from = instruction.ip();
        let mut push = |to, kind| refs.push(Xref { from, to, kind });
        let flow = instruction.flow_control();
        match flow {
            FlowControl::Call | FlowControl::UnconditionalBranch => {
                let target = instruction.near_branch_target();
                if target != 0 && mapped(target).is_some_and(Section::executable) {
                    push(target, if flow == FlowControl::Call { RefKind::Call } else { RefKind::Jump });
                }
                continue;
            }
            FlowControl::ConditionalBranch => continue,
            _ => {}
        }
        if let Some(target) = memory_target(&instruction).filter(|&t| mapped(t).is_some()) {
            push(target, RefKind::Data);
        }
        // Imediatos só parecem ponteiros quando a imagem tem base fixa e alta.
        if image.native.base >= 0x1_0000 {
            for index in 0..instruction.op_count() {
                let kind = instruction.op_kind(index);
                if matches!(kind, OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64) {
                    let value = instruction.immediate(index);
                    if mapped(value).is_some() {
                        push(value, RefKind::Data);
                    }
                }
            }
        }
    }
}

fn adr_target(word: u32, ip: u64) -> u64 {
    let immediate = ((word >> 5 & 0x7_ffff) << 2) | (word >> 29 & 3);
    ip.wrapping_add_signed(i64::from((immediate << 11) as i32 >> 11))
}

fn sweep_arm64(code: &[u8], va: u64, image: &Image, refs: &mut Vec<Xref>) {
    let mapped = |target: u64| image.sections.iter().any(|s| s.va != 0 && s.contains(target));
    // Página carregada por ADRP em cada registrador e onde isso aconteceu.
    let mut pages: [Option<(u64, u64)>; 32] = [None; 32];
    for (index, chunk) in code.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*chunk);
        let from = va + index as u64 * 4;
        if word & 0x7c00_0000 == 0x1400_0000 {
            let delta = i64::from(((word & 0x03ff_ffff) << 6) as i32 >> 6) * 4;
            let to = from.wrapping_add_signed(delta);
            if mapped(to) {
                let kind = if word >> 31 == 1 { RefKind::Call } else { RefKind::Jump };
                refs.push(Xref { from, to, kind });
            }
        } else if word & 0x9f00_0000 == 0x9000_0000 {
            let immediate = ((word >> 5 & 0x7_ffff) << 2) | (word >> 29 & 3);
            let delta = i64::from((immediate << 11) as i32 >> 11) << 12;
            pages[(word & 31) as usize] = Some(((from & !0xfff).wrapping_add_signed(delta), from));
        } else if word & 0x9f00_0000 == 0x1000_0000 {
            let to = adr_target(word, from);
            if mapped(to) {
                refs.push(Xref { from, to, kind: RefKind::Data });
            }
        } else {
            let base = (word >> 5 & 31) as usize;
            let offset = if word & 0xffc0_0000 == 0x9100_0000 {
                Some(u64::from(word >> 10 & 0xfff))
            } else if word & 0x3b00_0000 == 0x3900_0000 {
                Some(u64::from(word >> 10 & 0xfff) << (word >> 30))
            } else {
                None
            };
            if let (Some(offset), Some((page, at))) = (offset, pages[base]) {
                if from - at <= 64 && mapped(page + offset) {
                    refs.push(Xref { from, to: page + offset, kind: RefKind::Data });
                }
            }
        }
    }
}

pub struct Line {
    pub va: u64,
    pub len: usize,
    pub op: String,
    pub args: String,
    /// Endereço para onde a instrução aponta (salto, chamada ou dado).
    pub target: Option<u64>,
    pub flow: &'static str,
}

/// Desmonta um trecho contínuo. `thumb` só importa em ARM de 32 bits.
pub fn disassemble(code: &[u8], va: u64, arch: Arch, bits: u32, thumb: bool, limit: usize) -> Vec<Line> {
    match arch {
        Arch::X86 => disassemble_x86(code, va, bits, limit),
        Arch::Arm64 => disassemble_arm64(code, va, limit),
        Arch::Arm => disassemble_arm(code, va, thumb, limit),
        Arch::Unsupported => Vec::new(),
    }
}

fn disassemble_x86(code: &[u8], va: u64, bits: u32, limit: usize) -> Vec<Line> {
    let mut formatter = IntelFormatter::new();
    let options = formatter.options_mut();
    options.set_hex_prefix("0x");
    options.set_hex_suffix("");
    options.set_uppercase_hex(false);
    options.set_space_after_operand_separator(true);
    options.set_rip_relative_addresses(false);
    options.set_branch_leading_zeros(false);
    options.set_small_hex_numbers_in_decimal(true);
    let mut decoder = Decoder::with_ip(bits, code, va, DecoderOptions::NONE);
    let mut lines = Vec::new();
    let mut text = String::new();
    while decoder.can_decode() && lines.len() < limit {
        let instruction = decoder.decode();
        text.clear();
        formatter.format(&instruction, &mut text);
        let (op, args) = text.split_once(' ').unwrap_or((&text, ""));
        let flow = match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => "call",
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => "jump",
            FlowControl::ConditionalBranch => "branch",
            FlowControl::Return => "ret",
            _ => "",
        };
        let near = instruction.near_branch_target();
        let target = if near != 0 {
            Some(near)
        } else {
            memory_target(&instruction).or_else(|| {
                (0..instruction.op_count())
                    .find(|&i| {
                        matches!(
                            instruction.op_kind(i),
                            OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
                        )
                    })
                    .map(|i| instruction.immediate(i))
                    .filter(|&value| value > 0xffff)
            })
        };
        lines.push(Line {
            va: instruction.ip(),
            len: instruction.len(),
            op: op.to_string(),
            args: args.trim().to_string(),
            target,
            flow,
        });
    }
    lines
}

fn split(text: &str) -> (String, String) {
    let (op, args) = text.split_once(' ').unwrap_or((text, ""));
    (op.to_lowercase(), args.trim().to_string())
}

fn disassemble_arm64(code: &[u8], va: u64, limit: usize) -> Vec<Line> {
    let decoder = yaxpeax_arm::armv8::a64::InstDecoder::default();
    let mut pages: [Option<u64>; 32] = [None; 32];
    let mut lines = Vec::new();
    for (index, chunk) in code.as_chunks::<4>().0.iter().enumerate().take(limit) {
        let ip = va + index as u64 * 4;
        let word = u32::from_le_bytes(*chunk);
        let text =
            decoder.decode(&mut U8Reader::new(chunk)).map_or_else(|_| format!(".word 0x{word:08x}"), |i| i.to_string());
        let (op, mut args) = split(&text);
        let relative = |bits: u32, shift: u32| {
            let raw = (word >> shift) & ((1 << bits) - 1);
            let delta = i64::from((raw << (32 - bits)) as i32 >> (32 - bits)) * 4;
            ip.wrapping_add_signed(delta)
        };
        let (flow, target) = if word & 0xfc00_0000 == 0x9400_0000 {
            ("call", Some(relative(26, 0)))
        } else if word & 0xfc00_0000 == 0x1400_0000 {
            ("jump", Some(relative(26, 0)))
        } else if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
            ("branch", Some(relative(19, 5)))
        } else if word & 0x7e00_0000 == 0x3600_0000 {
            ("branch", Some(relative(14, 5)))
        } else if word & 0xffff_fc1f == 0xd65f_0000 {
            ("ret", None)
        } else if word & 0xffff_fc1f == 0xd63f_0000 {
            ("call", None)
        } else if word & 0x9f00_0000 == 0x9000_0000 {
            let immediate = ((word >> 5 & 0x7_ffff) << 2) | (word >> 29 & 3);
            let page = (ip & !0xfff).wrapping_add_signed(i64::from((immediate << 11) as i32 >> 11) << 12);
            pages[(word & 31) as usize] = Some(page);
            args = format!("x{}, 0x{page:x}", word & 31);
            ("", None)
        } else if word & 0x9f00_0000 == 0x1000_0000 {
            let target = adr_target(word, ip);
            args = format!("x{}, 0x{target:x}", word & 31);
            ("", Some(target))
        } else {
            let base = (word >> 5 & 31) as usize;
            let offset = if word & 0xffc0_0000 == 0x9100_0000 {
                Some(u64::from(word >> 10 & 0xfff))
            } else if word & 0x3b00_0000 == 0x3900_0000 {
                Some(u64::from(word >> 10 & 0xfff) << (word >> 30))
            } else {
                None
            };
            ("", offset.and_then(|o| pages[base].map(|page| page + o)))
        };
        if let (true, Some(target)) = (!flow.is_empty(), target) {
            // O texto original usa deslocamento relativo ("$+0x10"); mostramos o endereço final.
            let prefix = args.rsplit_once(',').map(|(p, _)| format!("{p}, ")).unwrap_or_default();
            args = format!("{prefix}0x{target:x}");
        }
        lines.push(Line { va: ip, len: 4, op, args, target, flow });
    }
    lines
}

fn disassemble_arm(code: &[u8], va: u64, thumb: bool, limit: usize) -> Vec<Line> {
    use yaxpeax_arch::LengthedInstruction;
    let mut decoder = yaxpeax_arm::armv7::InstDecoder::default();
    decoder.set_thumb_mode(thumb);
    let mut lines = Vec::new();
    let mut at = 0;
    while at < code.len() && lines.len() < limit {
        let (text, len) = match decoder.decode(&mut U8Reader::new(&code[at..])) {
            Ok(instruction) => (instruction.to_string(), instruction.len().to_const() as usize),
            Err(_) => ("(inválida)".to_string(), if thumb { 2 } else { 4 }),
        };
        let len = len.clamp(2, 4).min(code.len() - at);
        let (op, args) = split(&text);
        let flow = if op.starts_with("bl") {
            "call"
        } else if op == "b" || op == "bx" {
            "jump"
        } else {
            ""
        };
        lines.push(Line { va: va + at as u64, len, op, args, target: None, flow });
        at += len;
    }
    lines
}
