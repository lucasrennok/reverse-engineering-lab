//! Transforma um módulo Python compilado em uma listagem legível, parecida com a do `dis`.

use super::marshal::{Code, Obj};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::rc::Rc;
use std::sync::LazyLock;

const MAX_VALUE: usize = 2000;
/// Uma listagem maior que isto não abre bem na tela.
const MAX_LISTING: usize = 2_500_000;

#[derive(Deserialize)]
struct Raw {
    minor: u32,
    magic: u16,
    ops: String,
    nb: String,
    i1: String,
    i2: String,
    special: String,
    common: String,
    cmp: String,
}

struct Op {
    name: String,
    /// c constante, n nome, l local, f célula, r salto relativo, a salto absoluto, p comparação, b operador.
    kind: char,
    /// Instruções vazias que vêm depois, usadas pelo Python em tempo de execução.
    cache: usize,
}

struct Table {
    minor: u32,
    magic: u16,
    ops: HashMap<u8, Op>,
    operators: Vec<String>,
    unary: Vec<String>,
    binary: Vec<String>,
    special: Vec<String>,
    common: Vec<String>,
    compare: Vec<String>,
}

/// Gerado a partir do módulo `opcode` de cada versão oficial do Python.
static TABLES: LazyLock<Vec<Table>> = LazyLock::new(|| {
    let raw: Vec<Raw> = serde_json::from_str(include_str!("opcodes.json")).expect("tabela de instruções válida");
    let words = |text: &str| text.split_whitespace().map(String::from).collect();
    raw.into_iter()
        .map(|raw| Table {
            minor: raw.minor,
            magic: raw.magic,
            ops: raw.ops.split_whitespace().filter_map(op).collect(),
            operators: words(&raw.nb),
            unary: words(&raw.i1),
            binary: words(&raw.i2),
            special: words(&raw.special),
            common: words(&raw.common),
            compare: raw.cmp.split('|').map(String::from).collect(),
        })
        .collect()
});

fn op(text: &str) -> Option<(u8, Op)> {
    let mut parts = text.split(':');
    let code = parts.next()?.parse().ok()?;
    let name = parts.next()?.to_string();
    Some((code, Op { name, kind: parts.next()?.chars().next()?, cache: parts.next()?.parse().ok()? }))
}

fn table(minor: u32) -> Option<&'static Table> {
    TABLES.iter().find(|table| table.minor == minor)
}

/// Número que identifica a versão no começo de um `.pyc`.
pub fn magic(minor: u32) -> Option<u16> {
    table(minor).map(|table| table.magic)
}

struct Instruction {
    at: usize,
    name: &'static str,
    value: String,
    target: Option<usize>,
}

fn pick(list: &[String], index: usize) -> String {
    list.get(index).cloned().unwrap_or_else(|| format!("? {index}"))
}

fn instructions(code: &Code, table: &'static Table) -> Vec<Instruction> {
    let minor = table.minor;
    let unit = if minor >= 10 { 2 } else { 1 };
    let mut out = Vec::new();
    let (mut at, mut extended) = (0, 0usize);
    while let Some(&[number, low]) = code.code.get(at..at + 2) {
        let here = at;
        at += 2;
        let Some(op) = table.ops.get(&number) else {
            out.push(Instruction { at: here, name: "(desconhecida)", value: number.to_string(), target: None });
            extended = 0;
            continue;
        };
        at += op.cache * 2;
        let arg = (extended << 8 | usize::from(low)) & 0xffff_ffff;
        if op.name == "EXTENDED_ARG" {
            extended = arg;
            continue;
        }
        extended = 0;
        if op.name == "CACHE" {
            continue;
        }
        let local = |index: usize| pick(&code.locals, index);
        let mut target = None;
        let value = match (op.kind, op.name.as_str()) {
            ('c', _) => code.consts.get(arg).map_or_else(|| format!("? {arg}"), |value| value.show(MAX_VALUE)),
            ('n', "LOAD_GLOBAL") if minor >= 11 => pick(&code.names, arg >> 1),
            ('n', "LOAD_ATTR") if minor >= 12 => pick(&code.names, arg >> 1),
            ('n', "LOAD_SUPER_ATTR") => pick(&code.names, arg >> 2),
            ('n', _) => pick(&code.names, arg),
            // Duas variáveis em uma instrução só.
            ('l', name) if name.matches("_FAST").count() > 1 && !name.contains("CLEAR") => {
                format!("{}, {}", local(arg >> 4), local(arg & 15))
            }
            ('l', _) => local(arg),
            ('f', _) if minor >= 11 => local(arg),
            ('f', _) => pick(&code.cells, arg),
            ('p', _) => match minor {
                ..=11 => pick(&table.compare, arg),
                12 => pick(&table.compare, arg >> 4),
                _ => pick(&table.compare, arg >> 5),
            },
            ('b', _) => pick(&table.operators, arg),
            ('a', _) => {
                target = Some(arg * unit);
                String::new()
            }
            ('r', name) => {
                target =
                    if name.contains("BACKWARD") { at.checked_sub(arg * unit) } else { at.checked_add(arg * unit) };
                String::new()
            }
            (_, "IS_OP") => if arg == 1 { "is not" } else { "is" }.into(),
            (_, "CONTAINS_OP") => if arg == 1 { "not in" } else { "in" }.into(),
            (_, "CALL_INTRINSIC_1") => pick(&table.unary, arg),
            (_, "CALL_INTRINSIC_2") => pick(&table.binary, arg),
            (_, "LOAD_SPECIAL") => pick(&table.special, arg),
            (_, "LOAD_COMMON_CONSTANT") => pick(&table.common, arg),
            _ if arg == 0
                && op.name != "LOAD_SMALL_INT"
                && !op.name.starts_with("CALL")
                && !op.name.starts_with("BUILD") =>
            {
                String::new()
            }
            _ => arg.to_string(),
        };
        out.push(Instruction { at: here, name: &op.name, value, target });
    }
    out
}

/// Posição no código → linha do arquivo original.
fn lines(code: &Code, minor: u32) -> BTreeMap<usize, i64> {
    let mut out = BTreeMap::new();
    let (mut at, mut line) = (0usize, code.first_line);
    if minor < 10 {
        out.insert(0, line);
        for pair in code.lines.as_chunks::<2>().0 {
            at += usize::from(pair[0]);
            line += i64::from(pair[1] as i8);
            out.insert(at, line);
        }
        return out;
    }
    if minor == 10 {
        for pair in code.lines.as_chunks::<2>().0 {
            if pair[1] as i8 != -128 {
                line += i64::from(pair[1] as i8);
                if pair[0] > 0 {
                    out.insert(at, line);
                }
            }
            at += usize::from(pair[0]);
        }
        return out;
    }
    let mut data = code.lines.iter().copied();
    while let Some(first) = data.next() {
        let kind = first >> 3 & 15;
        let known = match kind {
            15 => false,
            13 | 14 => {
                let raw = varint(&mut data);
                line += if raw & 1 == 1 { -((raw >> 1) as i64) } else { (raw >> 1) as i64 };
                if kind == 14 {
                    (0..3).for_each(|_| {
                        varint(&mut data);
                    });
                }
                true
            }
            10..=12 => {
                line += i64::from(kind - 10);
                (0..2).for_each(|_| {
                    data.next();
                });
                true
            }
            _ => {
                data.next();
                true
            }
        };
        if known {
            out.insert(at, line);
        }
        at += (usize::from(first & 7) + 1) * 2;
    }
    out
}

/// Seis bits por byte, do menos para o mais significativo.
fn varint(data: &mut impl Iterator<Item = u8>) -> u64 {
    let (mut value, mut shift) = (0u64, 0u32);
    for byte in data.by_ref() {
        value |= u64::from(byte & 63).checked_shl(shift).unwrap_or(0);
        shift += 6;
        if byte & 64 == 0 {
            break;
        }
    }
    value
}

/// Trechos protegidos por `try` ou `with`: (começo, fim, para onde vai o erro).
fn handlers(code: &Code) -> Vec<(usize, usize, usize)> {
    let mut data = code.exceptions.iter().copied();
    // Aqui os seis bits vêm do mais para o menos significativo.
    let mut next = || {
        let mut byte = data.next()?;
        let mut value = usize::from(byte & 63);
        while byte & 64 != 0 {
            byte = data.next()?;
            value = value.checked_mul(64)? | usize::from(byte & 63);
        }
        Some(value)
    };
    let mut out = Vec::new();
    while let (Some(start), Some(len), Some(target), Some(_)) = (next(), next(), next(), next()) {
        out.push((start.saturating_mul(2), start.saturating_add(len).saturating_mul(2), target.saturating_mul(2)));
    }
    out
}

fn signature(code: &Code) -> String {
    const VARARGS: u32 = 4;
    const VARKEYWORDS: u32 = 8;
    let named = code.args.saturating_add(code.keyword_only);
    let mut parts: Vec<String> = Vec::new();
    for (at, name) in code.locals.iter().take(named).enumerate() {
        if at == code.args {
            // Nomes depois do * só podem ser passados com o nome.
            let extra = (code.flags & VARARGS != 0).then(|| code.locals.get(named)).flatten();
            parts.push(format!("*{}", extra.map_or("", String::as_str)));
        }
        parts.push(name.clone());
        if at + 1 == code.positional_only {
            parts.push("/".into());
        }
    }
    let mut rest = code.locals.iter().skip(named);
    if code.flags & VARARGS != 0 {
        if let Some(name) = rest.next().filter(|_| code.keyword_only == 0) {
            parts.push(format!("*{name}"));
        }
    }
    if code.flags & VARKEYWORDS != 0 {
        parts.extend(rest.next().map(|name| format!("**{name}")));
    }
    parts.join(", ")
}

/// Todos os blocos de código do módulo, cada um com o nome completo.
fn blocks<'a>(code: &'a Code, name: String, out: &mut Vec<(String, &'a Code)>, seen: &mut BTreeSet<usize>) {
    // O mesmo bloco pode ser citado várias vezes em um arquivo adulterado.
    if !seen.insert(std::ptr::from_ref(code) as usize) {
        return;
    }
    let prefix = if name.is_empty() { String::new() } else { format!("{name}.") };
    out.push((name, code));
    for item in &code.consts {
        if let Obj::Code(inner) = &**item {
            blocks(inner, format!("{prefix}{}", inner.name), out, seen);
        }
    }
}

/// Listagem de um módulo já lido. `None` se a versão do Python não é conhecida pelo app.
pub fn write(name: &str, module: &Rc<Obj>, minor: u32) -> Option<String> {
    const OPTIMIZED: u32 = 1;
    let table = table(minor)?;
    let Obj::Code(module) = &**module else { return None };
    let mut all = Vec::new();
    blocks(module, String::new(), &mut all, &mut BTreeSet::new());
    let decoded: Vec<_> = all.iter().map(|(_, code)| instructions(code, table)).collect();

    let imports: BTreeSet<&str> = decoded
        .iter()
        .flatten()
        .filter(|item| item.name == "IMPORT_NAME" && !item.value.is_empty())
        .map(|item| item.value.as_str())
        .collect();
    let mut out = format!(
        "# {name}, compilado com Python 3.{minor}\n\
         # O executável guarda o programa compilado, sem o código-fonte. Estas são as instruções dele,\n\
         # agrupadas pela linha do arquivo original.\n"
    );
    if !imports.is_empty() {
        let _ = writeln!(out, "# Importa: {}", imports.into_iter().collect::<Vec<_>>().join(", "));
    }
    for ((name, code), items) in all.iter().zip(&decoded) {
        let title = if name.is_empty() {
            "\n# Corpo do arquivo".to_string()
        } else if code.flags & OPTIMIZED == 0 {
            format!("\nclass {name}:")
        } else {
            format!("\ndef {name}({}):", signature(code))
        };
        let _ = writeln!(out, "{title}");
        let lines = lines(code, minor);
        let targets: BTreeSet<usize> =
            items.iter().filter_map(|i| i.target).chain(handlers(code).iter().map(|h| h.2)).collect();
        let mut current = None;
        for item in items {
            let line = lines.range(..=item.at).next_back().map(|(_, line)| *line);
            if line != current {
                if let Some(line) = line {
                    let _ = writeln!(out, "    # linha {line}");
                }
                current = line;
            }
            let mark = if targets.contains(&item.at) { ">" } else { " " };
            let value = item.target.map_or_else(|| item.value.clone(), |at| format!("vai para {at}"));
            let text = format!("  {mark} {:>5}  {:<26} {value}", item.at, item.name);
            let _ = writeln!(out, "{}", text.trim_end());
            if out.len() > MAX_LISTING {
                out.push_str("\n# Cortado aqui por tamanho. O arquivo completo está na pasta pyc.\n");
                return Some(out);
            }
        }
        for (start, end, target) in handlers(code) {
            let _ = writeln!(out, "    # erro entre {start} e {end} vai para {target}");
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabelas_cobrem_as_versoes_atuais() {
        let versions: Vec<u32> = TABLES.iter().map(|table| table.minor).collect();
        assert_eq!(versions, [8, 9, 10, 11, 12, 13, 14]);
        assert!(TABLES.iter().all(|table| table.ops.len() > 100));
        assert_eq!(magic(12), Some(3531));
    }

    #[test]
    fn assinatura_mostra_cada_tipo_de_parametro() {
        let locals = ["a", "b", "c", "resto", "mais", "x"].map(String::from).to_vec();
        let code = |flags, keyword_only, args| Code {
            args,
            positional_only: 1,
            keyword_only,
            flags,
            locals: locals.clone(),
            ..Code::default()
        };
        assert_eq!(signature(&code(12, 1, 2)), "a, /, b, *resto, c, **mais");
        assert_eq!(signature(&code(12, 0, 3)), "a, /, b, c, *resto, **mais");
        assert_eq!(signature(&code(0, 1, 2)), "a, /, b, *, c");
    }
}
