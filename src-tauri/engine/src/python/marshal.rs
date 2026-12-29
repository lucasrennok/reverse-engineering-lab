//! Leitor do formato `marshal`, em que o Python guarda o código compilado. Só lê: nada é executado.

use std::fmt::Write;
use std::rc::Rc;

/// Aninhamento máximo; um arquivo adulterado não pode esgotar a pilha.
const MAX_DEPTH: usize = 120;

#[derive(Debug)]
pub enum Obj {
    None,
    Bool(bool),
    Ellipsis,
    Int(i64),
    /// Inteiro grande demais para 64 bits, já em hexadecimal.
    Big(String),
    Float(f64),
    Complex(f64, f64),
    Bytes(Vec<u8>),
    Str(String),
    Tuple(Vec<Rc<Obj>>),
    List(Vec<Rc<Obj>>),
    Set(Vec<Rc<Obj>>),
    Dict(Vec<(Rc<Obj>, Rc<Obj>)>),
    Slice(Vec<Rc<Obj>>),
    Code(Box<Code>),
    /// Fim de dicionário ou referência a algo ainda incompleto.
    Null,
}

#[derive(Debug, Default)]
pub struct Code {
    pub args: usize,
    pub positional_only: usize,
    pub keyword_only: usize,
    pub flags: u32,
    pub code: Vec<u8>,
    pub consts: Vec<Rc<Obj>>,
    pub names: Vec<String>,
    /// Variáveis locais; do 3.11 em diante, também as células e as livres, na mesma lista.
    pub locals: Vec<String>,
    /// Células e livres até o 3.10.
    pub cells: Vec<String>,
    pub name: String,
    pub first_line: i64,
    pub lines: Vec<u8>,
    pub exceptions: Vec<u8>,
}

impl Obj {
    pub fn text(&self) -> Option<&str> {
        match self {
            Obj::Str(text) => Some(text),
            _ => None,
        }
    }

    pub fn items(&self) -> &[Rc<Obj>] {
        match self {
            Obj::Tuple(items) | Obj::List(items) => items,
            _ => &[],
        }
    }

    pub fn int(&self) -> Option<i64> {
        match self {
            Obj::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// Como o Python escreveria o valor. O limite vale para o total: referências repetidas
    /// poderiam fazer um arquivo minúsculo virar gigabytes de texto.
    pub fn show(&self, limit: usize) -> String {
        let mut out = String::new();
        self.write(&mut out, limit);
        if out.len() >= limit {
            let mut end = limit;
            while !out.is_char_boundary(end) {
                end -= 1;
            }
            out.truncate(end);
            out.push_str("... (cortado)");
        }
        out
    }

    fn write(&self, out: &mut String, limit: usize) {
        if out.len() >= limit {
            return;
        }
        let list = |out: &mut String, open: &str, items: &[Rc<Obj>], close: &str| {
            out.push_str(open);
            for (at, item) in items.iter().enumerate() {
                if out.len() >= limit {
                    return;
                }
                if at > 0 {
                    out.push_str(", ");
                }
                item.write(out, limit);
            }
            out.push_str(close);
        };
        match self {
            Obj::None => out.push_str("None"),
            Obj::Bool(true) => out.push_str("True"),
            Obj::Bool(false) => out.push_str("False"),
            Obj::Ellipsis => out.push_str("..."),
            Obj::Null => out.push_str("<?>"),
            Obj::Int(value) => drop(write!(out, "{value}")),
            Obj::Big(value) => out.push_str(value),
            Obj::Float(value) => drop(write!(out, "{value:?}")),
            Obj::Complex(re, im) => drop(write!(out, "({re:?}+{im:?}j)")),
            Obj::Str(text) => {
                out.push('\'');
                for c in text.chars() {
                    if out.len() >= limit {
                        return;
                    }
                    escape(out, c, c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}'));
                }
                out.push('\'');
            }
            Obj::Bytes(bytes) => {
                out.push_str("b'");
                for &byte in bytes {
                    if out.len() >= limit {
                        return;
                    }
                    escape(out, char::from(byte), !(0x20..0x7f).contains(&byte));
                }
                out.push('\'');
            }
            Obj::Tuple(items) => list(out, "(", items, if items.len() == 1 { ",)" } else { ")" }),
            Obj::List(items) => list(out, "[", items, "]"),
            Obj::Set(items) => list(out, "{", items, "}"),
            Obj::Slice(items) => list(out, "slice(", items, ")"),
            Obj::Dict(items) => {
                out.push('{');
                for (key, value) in items {
                    if out.len() >= limit {
                        return;
                    }
                    key.write(out, limit);
                    out.push_str(": ");
                    value.write(out, limit);
                    out.push_str(", ");
                }
                out.push('}');
            }
            Obj::Code(code) => drop(write!(out, "<código de {}>", code.name)),
        }
    }
}

fn escape(out: &mut String, c: char, hidden: bool) {
    match c {
        '\\' => out.push_str("\\\\"),
        '\'' => out.push_str("\\'"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if hidden && u32::from(c) < 0x100 => drop(write!(out, "\\x{:02x}", u32::from(c))),
        c if hidden => drop(write!(out, "\\u{:04x}", u32::from(c))),
        c => out.push(c),
    }
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    refs: Vec<Rc<Obj>>,
    /// Versão menor do Python 3 (12 para 3.12): o formato do código muda entre elas.
    minor: u32,
}

/// Lê um valor completo. `None` quando os dados estão cortados ou não são `marshal`.
pub fn read(data: &[u8], minor: u32) -> Option<Rc<Obj>> {
    Reader { data, at: 0, refs: Vec::new(), minor }.value(0)
}

impl Reader<'_> {
    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let part = self.data.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(part)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn long(&mut self) -> Option<i32> {
        self.take(4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn size(&mut self) -> Option<usize> {
        usize::try_from(self.long()?).ok()
    }

    fn double(&mut self) -> Option<f64> {
        self.take(8)?.try_into().ok().map(f64::from_le_bytes)
    }

    fn sequence(&mut self, len: usize, depth: usize) -> Option<Vec<Rc<Obj>>> {
        // Cada item ocupa ao menos um byte, então um tamanho inventado acaba com os dados.
        (0..len).map(|_| self.value(depth + 1)).collect()
    }

    fn big(&mut self) -> Option<Obj> {
        let count = self.long()?;
        let mut digits = Vec::new();
        for _ in 0..count.unsigned_abs() {
            let pair = self.take(2)?;
            digits.push(u32::from(u16::from_le_bytes([pair[0], pair[1]]) & 0x7fff));
        }
        if digits.len() <= 4 {
            let value = digits.iter().rev().fold(0i64, |sum, &digit| sum << 15 | i64::from(digit));
            return Some(Obj::Int(if count < 0 { -value } else { value }));
        }
        // Junta os grupos de 15 bits em grupos de 4.
        let (mut hex, mut hold, mut bits) = (Vec::new(), 0u32, 0);
        for digit in digits {
            hold |= digit << bits;
            bits += 15;
            while bits >= 4 {
                hex.push(char::from_digit(hold & 15, 16)?);
                hold >>= 4;
                bits -= 4;
            }
        }
        hex.push(char::from_digit(hold & 15, 16)?);
        let text: String = hex.into_iter().rev().skip_while(|&c| c == '0').collect();
        Some(Obj::Big(format!("{}0x{text}", if count < 0 { "-" } else { "" })))
    }

    fn value(&mut self, depth: usize) -> Option<Rc<Obj>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let tag = self.byte()?;
        let kind = tag & 0x7f;
        if kind == b'r' {
            let index = self.size()?;
            return self.refs.get(index).cloned();
        }
        // A posição é reservada antes do conteúdo, que pode criar as próprias referências.
        let slot = (tag & 0x80 != 0).then(|| {
            self.refs.push(Rc::new(Obj::Null));
            self.refs.len() - 1
        });
        let text = |bytes: &[u8], latin: bool| {
            Obj::Str(if latin {
                bytes.iter().map(|&b| char::from(b)).collect()
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            })
        };
        let value = match kind {
            b'0' => Obj::Null,
            b'N' => Obj::None,
            b'F' => Obj::Bool(false),
            b'T' => Obj::Bool(true),
            b'.' | b'S' => Obj::Ellipsis,
            b'i' => Obj::Int(i64::from(self.long()?)),
            b'I' => Obj::Int(self.take(8)?.try_into().ok().map(i64::from_le_bytes)?),
            b'l' => self.big()?,
            b'g' => Obj::Float(self.double()?),
            b'y' => Obj::Complex(self.double()?, self.double()?),
            b's' => {
                let len = self.size()?;
                Obj::Bytes(self.take(len)?.to_vec())
            }
            b'u' | b't' => {
                let len = self.size()?;
                text(self.take(len)?, false)
            }
            b'a' | b'A' => {
                let len = self.size()?;
                text(self.take(len)?, true)
            }
            b'z' | b'Z' => {
                let len = usize::from(self.byte()?);
                text(self.take(len)?, true)
            }
            b')' => {
                let len = usize::from(self.byte()?);
                Obj::Tuple(self.sequence(len, depth)?)
            }
            b'(' | b'[' | b'<' | b'>' => {
                let len = self.size()?;
                let items = self.sequence(len, depth)?;
                match kind {
                    b'(' => Obj::Tuple(items),
                    b'[' => Obj::List(items),
                    _ => Obj::Set(items),
                }
            }
            b':' => Obj::Slice(self.sequence(3, depth)?),
            b'{' => {
                let mut items = Vec::new();
                loop {
                    let key = self.value(depth + 1)?;
                    if matches!(*key, Obj::Null) {
                        break;
                    }
                    items.push((key, self.value(depth + 1)?));
                }
                Obj::Dict(items)
            }
            b'c' => Obj::Code(Box::new(self.code(depth)?)),
            _ => return None,
        };
        let value = Rc::new(value);
        if let Some(slot) = slot {
            self.refs[slot] = value.clone();
        }
        Some(value)
    }

    fn code(&mut self, depth: usize) -> Option<Code> {
        let modern = self.minor >= 11;
        let mut code = Code { args: self.size()?, ..Code::default() };
        code.positional_only = self.size()?;
        code.keyword_only = self.size()?;
        if !modern {
            self.long()?; // quantidade de variáveis locais
        }
        self.long()?; // tamanho da pilha
        code.flags = self.long()? as u32;
        let next = |reader: &mut Self| reader.value(depth + 1);
        let bytes = |reader: &mut Self| match &*reader.value(depth + 1)? {
            Obj::Bytes(bytes) => Some(bytes.clone()),
            _ => None,
        };
        let names = |reader: &mut Self| -> Option<Vec<String>> {
            let list = reader.value(depth + 1)?;
            Some(list.items().iter().map(|item| item.text().unwrap_or("?").to_string()).collect())
        };
        code.code = bytes(self)?;
        code.consts = next(self)?.items().to_vec();
        code.names = names(self)?;
        code.locals = names(self)?;
        if modern {
            next(self)?; // tipo de cada variável
        } else {
            let free = names(self)?;
            code.cells = names(self)?;
            code.cells.extend(free);
        }
        next(self)?; // caminho do arquivo no computador de quem compilou
        code.name = next(self)?.text()?.to_string();
        if modern {
            next(self)?; // nome completo; o app monta o dele
        }
        code.first_line = i64::from(self.long()?);
        code.lines = bytes(self)?;
        if modern {
            code.exceptions = bytes(self)?;
        }
        Some(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_valores_e_referencias() {
        // ("oi", "oi", -1, 2**70, 1.5), com o segundo "oi" como referência
        let data = [
            b"\x29\x05\xda\x02oi\x72\x00\x00\x00\x00\x69\xff\xff\xff\xff".as_slice(),
            b"\x6c\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04",
            b"\x67\x00\x00\x00\x00\x00\x00\xf8\x3f",
        ]
        .concat();
        assert_eq!(read(&data, 12).unwrap().show(200), "('oi', 'oi', -1, 0x400000000000000000, 1.5)");
    }

    #[test]
    fn dados_adulterados_nao_derrubam() {
        assert!(read(b"(\xff\xff\xff\x7f", 12).is_none());
        assert!(read(&[b')', 1].repeat(100_000), 12).is_none());
        assert!(read(b"r\x05\x00\x00\x00", 12).is_none());
        // Cada nível repete o anterior dez vezes: sem limite, seriam 10^20 itens.
        let mut data = vec![b')' | 0x80, 21, b')' | 0x80, 1, b'N'];
        for level in 1..=20u8 {
            data.extend([b')' | 0x80, 10]);
            (0..10).for_each(|_| data.extend([b'r', level, 0, 0, 0]));
        }
        assert!(read(&data, 12).unwrap().show(1000).len() < 1100);
    }
}
