//! Leitura de DEX: classes, métodos, textos, chamadas e listagem Smali simplificada.

use crate::bytes::{u16_at, u32_at, u64_at, uleb};
use crate::model::{RefKind, Xref};
use crate::native::code::Line;

const NO_INDEX: u32 = u32::MAX;

pub struct Method {
    pub class: String,
    pub name: String,
    pub signature: String,
    /// Posição das instruções (em bytes) e quantidade de unidades de 16 bits.
    pub code: Option<(usize, usize)>,
    pub registers: u16,
    pub access: u32,
    pub defined: bool,
}

pub struct Dex {
    pub name: String,
    pub data: Vec<u8>,
    pub strings: Vec<String>,
    types: Vec<u32>,
    pub methods: Vec<Method>,
    fields: Vec<(u16, u16, u32)>,
    /// (classe, classe-mãe) de cada classe definida aqui.
    pub classes: Vec<(String, String)>,
}

/// Ids globais: o número do DEX fica nos bits altos para não colidir entre arquivos.
pub fn method_id(dex: usize, index: usize) -> u64 {
    (dex as u64) << 32 | index as u64
}

pub fn string_id(dex: usize, index: usize) -> u64 {
    1 << 48 | method_id(dex, index)
}

pub fn split_id(id: u64) -> (usize, usize) {
    ((id >> 32 & 0xffff) as usize, (id & 0xffff_ffff) as usize)
}

/// "Lcom/app/Main;" → "com.app.Main".
pub fn pretty_type(raw: &str) -> String {
    let dims = raw.chars().take_while(|&c| c == '[').count();
    let base = match &raw[dims..] {
        "V" => "void".into(),
        "Z" => "boolean".into(),
        "B" => "byte".into(),
        "S" => "short".into(),
        "C" => "char".into(),
        "I" => "int".into(),
        "J" => "long".into(),
        "F" => "float".into(),
        "D" => "double".into(),
        name => name.trim_start_matches('L').trim_end_matches(';').replace('/', "."),
    };
    base + &"[]".repeat(dims)
}

/// MUTF-8 com tolerância: nomes ofuscados podem ser inválidos.
fn mutf8(data: &[u8], mut at: usize) -> Option<String> {
    uleb(data, &mut at)?;
    let end = at + data.get(at..)?.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&data[at..end]).into_owned())
}

impl Dex {
    pub fn parse(name: String, data: Vec<u8>) -> Option<Self> {
        if !data.starts_with(b"dex\n") {
            return None;
        }
        let table = |at: usize| Some((u32_at(&data, at)? as usize, u32_at(&data, at + 4)? as usize));
        let (string_count, string_ids) = table(0x38)?;
        let (type_count, type_ids) = table(0x40)?;
        let (_, proto_ids) = table(0x48)?;
        let (field_count, field_ids) = table(0x50)?;
        let (method_count, method_ids) = table(0x58)?;
        let (class_count, class_defs) = table(0x60)?;
        if [string_count, type_count, field_count, method_count, class_count]
            .iter()
            .any(|&count| count > data.len() / 4)
        {
            return None;
        }
        let strings: Vec<String> = (0..string_count)
            .map(|i| u32_at(&data, string_ids + i * 4).and_then(|o| mutf8(&data, o as usize)).unwrap_or_default())
            .collect();
        let types: Vec<u32> = (0..type_count).map(|i| u32_at(&data, type_ids + i * 4).unwrap_or(0)).collect();
        let type_name = |index: usize| -> &str {
            types.get(index).and_then(|&s| strings.get(s as usize)).map_or("?", String::as_str)
        };
        let signature = |proto: usize| -> Option<String> {
            let at = proto_ids + proto * 12;
            let result = type_name(u32_at(&data, at + 4)? as usize);
            let list = u32_at(&data, at + 8)? as usize;
            let mut params = String::new();
            if list != 0 {
                for i in 0..(u32_at(&data, list)? as usize).min(255) {
                    params += type_name(u16_at(&data, list + 4 + i * 2)? as usize);
                }
            }
            Some(format!("({params}){result}"))
        };
        let mut methods: Vec<Method> = (0..method_count)
            .map(|i| {
                let at = method_ids + i * 8;
                let class = u16_at(&data, at).unwrap_or(0) as usize;
                let proto = u16_at(&data, at + 2).unwrap_or(0) as usize;
                let name = u32_at(&data, at + 4).unwrap_or(0) as usize;
                Method {
                    class: type_name(class).to_string(),
                    name: strings.get(name).cloned().unwrap_or_default(),
                    signature: signature(proto).unwrap_or_default(),
                    code: None,
                    registers: 0,
                    access: 0,
                    defined: false,
                }
            })
            .collect();
        let classes = (0..class_count)
            .filter_map(|i| {
                let at = class_defs + i * 32;
                Some((
                    type_name(u32_at(&data, at)? as usize).to_string(),
                    type_name(u32_at(&data, at + 8)? as usize).to_string(),
                ))
            })
            .collect();
        let fields = (0..field_count)
            .filter_map(|i| {
                let at = field_ids + i * 8;
                Some((u16_at(&data, at)?, u16_at(&data, at + 2)?, u32_at(&data, at + 4)?))
            })
            .collect();
        for i in 0..class_count {
            if let Some(at) = u32_at(&data, class_defs + i * 32 + 24).filter(|&o| o != 0) {
                read_class(&data, at as usize, &mut methods);
            }
        }
        Some(Self { name, strings, types, methods, fields, classes, data })
    }

    fn string(&self, index: u32) -> &str {
        self.strings.get(index as usize).map_or("?", String::as_str)
    }

    fn type_name(&self, index: u32) -> &str {
        self.types.get(index as usize).map_or("?", |&s| self.string(s))
    }

    fn describe(&self, op: u8, index: u32) -> String {
        match op {
            0x1a | 0x1b => format!("{:?}", self.string(index)),
            0x1c | 0x1f | 0x20 | 0x22..=0x25 => self.type_name(index).to_string(),
            0x52..=0x6d => self.fields.get(index as usize).map_or("?".into(), |&(class, kind, name)| {
                format!("{}->{}:{}", self.type_name(class.into()), self.string(name), self.type_name(kind.into()))
            }),
            0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => self
                .methods
                .get(index as usize)
                .map_or("?".into(), |m| format!("{}->{}{}", m.class, m.name, m.signature)),
            _ => format!("@{index}"),
        }
    }

    /// Percorre as instruções: posição (em unidades), opcode e índice usado pela instrução.
    fn walk(&self, method: &Method, mut visit: impl FnMut(usize, u8, usize)) {
        let Some((base, count)) = method.code else {
            return;
        };
        let mut at = 0;
        while at < count {
            let Some(unit) = u16_at(&self.data, base + at * 2) else {
                break;
            };
            let op = (unit & 0xff) as u8;
            // Tabelas de switch e de arrays ficam misturadas ao código.
            let payload = match unit {
                0x0100 => u16_at(&self.data, base + at * 2 + 2).map(|n| n as usize * 2 + 4),
                0x0200 => u16_at(&self.data, base + at * 2 + 2).map(|n| n as usize * 4 + 2),
                0x0300 => {
                    let width = u16_at(&self.data, base + at * 2 + 2).unwrap_or(0) as usize;
                    let size = u32_at(&self.data, base + at * 2 + 4).unwrap_or(0) as usize;
                    Some(width.saturating_mul(size).div_ceil(2) + 4)
                }
                _ => None,
            };
            let length = payload.unwrap_or_else(|| FORMATS[op as usize].length());
            visit(at, if payload.is_some() { 0 } else { op }, length);
            at += length;
        }
    }

    fn index_of(&self, base: usize, at: usize, op: u8) -> Option<u32> {
        let p = base + at * 2 + 2;
        if op == 0x1b {
            u32_at(&self.data, p)
        } else {
            u16_at(&self.data, p).map(u32::from)
        }
    }

    /// Chamadas e textos usados por cada método, já com ids globais.
    pub fn refs(&self, dex: usize, target: impl Fn(usize) -> u64, out: &mut Vec<Xref>) {
        for (index, method) in self.methods.iter().enumerate() {
            let Some((base, _)) = method.code else {
                continue;
            };
            let from = method_id(dex, index);
            self.walk(method, |at, op, _| {
                let Some(value) = self.index_of(base, at, op) else {
                    return;
                };
                match op {
                    0x1a | 0x1b => out.push(Xref { from, to: string_id(dex, value as usize), kind: RefKind::Data }),
                    0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb if (value as usize) < self.methods.len() => {
                        out.push(Xref { from, to: target(value as usize), kind: RefKind::Call });
                    }
                    _ => {}
                }
            });
        }
    }

    pub fn listing(&self, dex: usize, index: usize, target: impl Fn(usize) -> u64, limit: usize) -> Vec<Line> {
        let mut lines = Vec::new();
        let Some((method, (base, _))) = self.methods.get(index).and_then(|m| Some((m, m.code?))) else {
            return lines;
        };
        self.walk(method, |at, op, length| {
            if lines.len() >= limit {
                return;
            }
            let p = base + at * 2;
            let unit = |i: usize| u16_at(&self.data, p + i * 2).unwrap_or(0);
            let format = if op == 0 && length > 1 { Format::Payload } else { FORMATS[op as usize] };
            let args = self.operands(format, op, at, &unit);
            let value = self.index_of(base, at, op).unwrap_or(NO_INDEX) as usize;
            let (flow, id) = match op {
                0x1a | 0x1b => ("", Some(string_id(dex, value))),
                0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb if value < self.methods.len() => ("call", Some(target(value))),
                0x0e..=0x11 | 0x27 => ("ret", None),
                0x28..=0x2a => ("jump", None),
                0x2b | 0x2c | 0x32..=0x3d => ("branch", None),
                _ => ("", None),
            };
            lines.push(Line {
                va: at as u64,
                len: length * 2,
                op: if matches!(format, Format::Payload) { "tabela".into() } else { MNEMONICS[op as usize].into() },
                args,
                target: id,
                jumps: self.jumps(format, op, p, at),
                flow,
            });
        });
        lines
    }

    /// Bytes de cada instrução em formato YARA. Índices de textos e métodos mudam a cada compilação e viram ??.
    pub fn pattern(&self, index: usize, from: u64, count: usize) -> Vec<(String, String)> {
        let Some(base) = self.code_offset(index) else {
            return Vec::new();
        };
        self.listing(0, index, |_| 0, usize::MAX)
            .into_iter()
            .skip_while(|line| line.va < from)
            .take(count)
            .map(|line| {
                let at = base + line.va as usize * 2;
                let bytes = self.data.get(at..at + line.len).unwrap_or(&[]);
                let indexed = bytes.first().is_some_and(
                    |op| matches!(op, 0x1a..=0x1c | 0x1f | 0x20 | 0x22..=0x25 | 0x52..=0x78 | 0xfa..=0xff),
                );
                let text: Vec<String> = bytes
                    .iter()
                    .enumerate()
                    .map(|(n, b)| if indexed && (2..4).contains(&n) { "??".into() } else { format!("{b:02X}") })
                    .collect();
                (text.join(" "), format!("{} {}", line.op, line.args).trim().replace(['\n', '\r'], " "))
            })
            .collect()
    }

    pub fn code_offset(&self, index: usize) -> Option<usize> {
        self.methods.get(index)?.code.map(|(base, _)| base)
    }

    /// Destinos do desvio, em unidades desde o começo do método.
    fn jumps(&self, format: Format, op: u8, p: usize, at: usize) -> Vec<u64> {
        use Format::*;
        let word = |i: usize| u32_at(&self.data, p + i * 2).unwrap_or(0) as i32;
        let half = |i: usize| i64::from(u16_at(&self.data, p + i * 2).unwrap_or(0) as i16);
        let land = |delta: i64| u64::try_from(at as i64 + delta).ok();
        match (format, op) {
            (F10t, _) => land(half(0) >> 8).into_iter().collect(),
            (F20t | F21t | F22t, _) => land(half(1)).into_iter().collect(),
            (F30t, _) => land(i64::from(word(1))).into_iter().collect(),
            (F31t, 0x2b | 0x2c) => {
                // Tabela: identificação, quantidade e então os destinos (packed) ou chaves e destinos (sparse).
                let Some(table) = p.checked_add_signed(word(1) as isize * 2) else {
                    return Vec::new();
                };
                let count = u16_at(&self.data, table + 2).unwrap_or(0) as usize;
                let first = if op == 0x2b { table + 8 } else { table + 4 + count * 4 };
                let mut out: Vec<u64> =
                    (0..count).filter_map(|i| land(i64::from(u32_at(&self.data, first + i * 4)? as i32))).collect();
                out.sort_unstable();
                out.dedup();
                out
            }
            _ => Vec::new(),
        }
    }

    fn operands(&self, format: Format, op: u8, at: usize, unit: &dyn Fn(usize) -> u16) -> String {
        use Format::*;
        let first = unit(0);
        let (aa, a, b) = (first >> 8, first >> 8 & 15, first >> 12);
        let word = |i: usize| u32::from(unit(i)) | u32::from(unit(i + 1)) << 16;
        let jump = |delta: i64| format!(":{:04x}", (at as i64 + delta).max(0));
        let named = |index: u32| self.describe(op, index);
        match format {
            F10x => String::new(),
            F12x => format!("v{a}, v{b}"),
            F11n => format!("v{a}, {}", (first as i16) >> 12),
            F11x => format!("v{aa}"),
            F10t => jump(i64::from(first as i16 >> 8)),
            F20t => jump(i64::from(unit(1) as i16)),
            F30t => jump(i64::from(word(1) as i32)),
            F22x => format!("v{aa}, v{}", unit(1)),
            F32x => format!("v{}, v{}", unit(1), unit(2)),
            F21t => format!("v{aa}, {}", jump(i64::from(unit(1) as i16))),
            F22t => format!("v{a}, v{b}, {}", jump(i64::from(unit(1) as i16))),
            F31t => format!("v{aa}, {}", jump(i64::from(word(1) as i32))),
            F21s => format!("v{aa}, {}", unit(1) as i16),
            F21h => format!("v{aa}, 0x{:x}0000", unit(1)),
            F21c => format!("v{aa}, {}", named(unit(1).into())),
            F31c => format!("v{aa}, {}", named(word(1))),
            F31i => format!("v{aa}, {}", word(1) as i32),
            F51l => {
                let value = u64::from(word(1)) | u64::from(word(3)) << 32;
                format!("v{aa}, {}", value as i64)
            }
            F23x => format!("v{aa}, v{}, v{}", unit(1) & 255, unit(1) >> 8),
            F22b => format!("v{aa}, v{}, {}", unit(1) & 255, unit(1) as i16 >> 8),
            F22s => format!("v{a}, v{b}, {}", unit(1) as i16),
            F22c => format!("v{a}, v{b}, {}", named(unit(1).into())),
            F35c | F45cc => {
                let regs = unit(2);
                let all = [regs & 15, regs >> 4 & 15, regs >> 8 & 15, regs >> 12, a];
                let list: Vec<String> = all.iter().take(b.min(5) as usize).map(|r| format!("v{r}")).collect();
                format!("{{{}}}, {}", list.join(", "), named(unit(1).into()))
            }
            F3rc | F4rcc => {
                let start = unit(2);
                let end = start.saturating_add(aa.saturating_sub(1));
                format!("{{v{start} .. v{end}}}, {}", named(unit(1).into()))
            }
            Payload => String::new(),
        }
    }
}

fn read_class(data: &[u8], mut at: usize, methods: &mut [Method]) -> Option<()> {
    let statics = uleb(data, &mut at)?;
    let instances = uleb(data, &mut at)?;
    let direct = uleb(data, &mut at)?;
    let virtuals = uleb(data, &mut at)?;
    for _ in 0..u64::from(statics) + u64::from(instances) {
        uleb(data, &mut at)?;
        uleb(data, &mut at)?;
    }
    for count in [direct, virtuals] {
        let mut index = 0_u32;
        for _ in 0..count {
            index = index.wrapping_add(uleb(data, &mut at)?);
            let access = uleb(data, &mut at)?;
            let code = uleb(data, &mut at)? as usize;
            let Some(method) = methods.get_mut(index as usize) else {
                continue;
            };
            method.defined = true;
            method.access = access;
            if code != 0 {
                method.registers = u16_at(data, code).unwrap_or(0);
                method.code = u32_at(data, code + 12).map(|units| (code + 16, units as usize));
            }
        }
    }
    Some(())
}

/// Compara o Adler-32 do cabeçalho com o conteúdo; diferença indica DEX editado sem ajuste.
pub fn checksum_ok(data: &[u8]) -> bool {
    let (mut a, mut b) = (1_u32, 0_u32);
    for chunk in data.get(12..).unwrap_or(&[]).chunks(5000) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    u32_at(data, 8) == Some(b << 16 | a) && u64_at(data, 0).is_some()
}

#[derive(Clone, Copy)]
enum Format {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
    Payload,
}

impl Format {
    fn length(self) -> usize {
        use Format::*;
        match self {
            F10x | F12x | F11n | F11x | F10t => 1,
            F20t | F22x | F21t | F21s | F21h | F21c | F23x | F22b | F22t | F22s | F22c => 2,
            F30t | F32x | F31i | F31t | F31c | F35c | F3rc => 3,
            F45cc | F4rcc => 4,
            F51l => 5,
            Payload => 1,
        }
    }
}

static FORMATS: [Format; 256] = {
    use Format::*;
    let mut table = [F10x; 256];
    let ranges: &[(usize, usize, Format)] = &[
        (0x01, 0x01, F12x),
        (0x02, 0x02, F22x),
        (0x03, 0x03, F32x),
        (0x04, 0x04, F12x),
        (0x05, 0x05, F22x),
        (0x06, 0x06, F32x),
        (0x07, 0x07, F12x),
        (0x08, 0x08, F22x),
        (0x09, 0x09, F32x),
        (0x0a, 0x0d, F11x),
        (0x0f, 0x11, F11x),
        (0x12, 0x12, F11n),
        (0x13, 0x13, F21s),
        (0x14, 0x14, F31i),
        (0x15, 0x15, F21h),
        (0x16, 0x16, F21s),
        (0x17, 0x17, F31i),
        (0x18, 0x18, F51l),
        (0x19, 0x19, F21h),
        (0x1a, 0x1a, F21c),
        (0x1b, 0x1b, F31c),
        (0x1c, 0x1c, F21c),
        (0x1d, 0x1e, F11x),
        (0x1f, 0x1f, F21c),
        (0x20, 0x20, F22c),
        (0x21, 0x21, F12x),
        (0x22, 0x22, F21c),
        (0x23, 0x23, F22c),
        (0x24, 0x24, F35c),
        (0x25, 0x25, F3rc),
        (0x26, 0x26, F31t),
        (0x27, 0x27, F11x),
        (0x28, 0x28, F10t),
        (0x29, 0x29, F20t),
        (0x2a, 0x2a, F30t),
        (0x2b, 0x2c, F31t),
        (0x2d, 0x31, F23x),
        (0x32, 0x37, F22t),
        (0x38, 0x3d, F21t),
        (0x44, 0x51, F23x),
        (0x52, 0x5f, F22c),
        (0x60, 0x6d, F21c),
        (0x6e, 0x72, F35c),
        (0x74, 0x78, F3rc),
        (0x7b, 0x8f, F12x),
        (0x90, 0xaf, F23x),
        (0xb0, 0xcf, F12x),
        (0xd0, 0xd7, F22s),
        (0xd8, 0xe2, F22b),
        (0xfa, 0xfa, F45cc),
        (0xfb, 0xfb, F4rcc),
        (0xfc, 0xfc, F35c),
        (0xfd, 0xfd, F3rc),
        (0xfe, 0xff, F21c),
    ];
    let mut r = 0;
    while r < ranges.len() {
        let mut op = ranges[r].0;
        while op <= ranges[r].1 {
            table[op] = ranges[r].2;
            op += 1;
        }
        r += 1;
    }
    table
};

#[rustfmt::skip]
static MNEMONICS: [&str; 256] = [
    "nop", "move", "move/from16", "move/16", "move-wide", "move-wide/from16", "move-wide/16", "move-object",
    "move-object/from16", "move-object/16", "move-result", "move-result-wide", "move-result-object", "move-exception", "return-void", "return",
    "return-wide", "return-object", "const/4", "const/16", "const", "const/high16", "const-wide/16", "const-wide/32",
    "const-wide", "const-wide/high16", "const-string", "const-string/jumbo", "const-class", "monitor-enter", "monitor-exit", "check-cast",
    "instance-of", "array-length", "new-instance", "new-array", "filled-new-array", "filled-new-array/range", "fill-array-data", "throw",
    "goto", "goto/16", "goto/32", "packed-switch", "sparse-switch", "cmpl-float", "cmpg-float", "cmpl-double",
    "cmpg-double", "cmp-long", "if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le",
    "if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez", "(inválida)", "(inválida)",
    "(inválida)", "(inválida)", "(inválida)", "(inválida)", "aget", "aget-wide", "aget-object", "aget-boolean",
    "aget-byte", "aget-char", "aget-short", "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte",
    "aput-char", "aput-short", "iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char",
    "iget-short", "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short",
    "sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short", "sput",
    "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short", "invoke-virtual", "invoke-super",
    "invoke-direct", "invoke-static", "invoke-interface", "(inválida)", "invoke-virtual/range", "invoke-super/range", "invoke-direct/range", "invoke-static/range",
    "invoke-interface/range", "(inválida)", "(inválida)", "neg-int", "not-int", "neg-long", "not-long", "neg-float",
    "neg-double", "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float", "long-to-double", "float-to-int",
    "float-to-long", "float-to-double", "double-to-int", "double-to-long", "double-to-float", "int-to-byte", "int-to-char", "int-to-short",
    "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int",
    "shl-int", "shr-int", "ushr-int", "add-long", "sub-long", "mul-long", "div-long", "rem-long",
    "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long", "add-float", "sub-float",
    "mul-float", "div-float", "rem-float", "add-double", "sub-double", "mul-double", "div-double", "rem-double",
    "add-int/2addr", "sub-int/2addr", "mul-int/2addr", "div-int/2addr", "rem-int/2addr", "and-int/2addr", "or-int/2addr", "xor-int/2addr",
    "shl-int/2addr", "shr-int/2addr", "ushr-int/2addr", "add-long/2addr", "sub-long/2addr", "mul-long/2addr", "div-long/2addr", "rem-long/2addr",
    "and-long/2addr", "or-long/2addr", "xor-long/2addr", "shl-long/2addr", "shr-long/2addr", "ushr-long/2addr", "add-float/2addr", "sub-float/2addr",
    "mul-float/2addr", "div-float/2addr", "rem-float/2addr", "add-double/2addr", "sub-double/2addr", "mul-double/2addr", "div-double/2addr", "rem-double/2addr",
    "add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16", "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16",
    "add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8",
    "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)",
    "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)",
    "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)", "(inválida)",
    "(inválida)", "(inválida)", "invoke-polymorphic", "invoke-polymorphic/range", "invoke-custom", "invoke-custom/range", "const-method-handle", "const-method-type",
];
