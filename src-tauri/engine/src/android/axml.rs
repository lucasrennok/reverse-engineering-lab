//! XML binário do Android (AndroidManifest.xml) e pools de texto de recursos.

use crate::bytes::{u16_at, u32_at};

#[derive(Debug, Clone, Default)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }

    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn to_xml(&self) -> String {
        let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        self.write(0, &mut out);
        out
    }

    fn write(&self, depth: usize, out: &mut String) {
        let pad = "    ".repeat(depth);
        out.push_str(&format!("{pad}<{}", self.name));
        for (key, value) in &self.attrs {
            let value = value.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
            let prefix = if matches!(key.as_str(), "package" | "platformBuildVersionCode" | "platformBuildVersionName")
            {
                ""
            } else {
                "android:"
            };
            if self.attrs.len() > 1 {
                out.push_str(&format!("\n{pad}    {prefix}{key}=\"{value}\""));
            } else {
                out.push_str(&format!(" {prefix}{key}=\"{value}\""));
            }
        }
        if self.children.is_empty() {
            out.push_str(" />\n");
            return;
        }
        out.push_str(">\n");
        for child in &self.children {
            child.write(depth + 1, out);
        }
        out.push_str(&format!("{pad}</{}>\n", self.name));
    }
}

/// Lê um pool de textos (chunk 0x0001) que começa em `at`.
pub fn string_pool(data: &[u8], at: usize) -> Option<Vec<String>> {
    if u16_at(data, at)? != 1 {
        return None;
    }
    let count = u32_at(data, at + 8)? as usize;
    let utf8 = u32_at(data, at + 16)? & 0x100 != 0;
    let base = at + u32_at(data, at + 20)? as usize;
    let header = u16_at(data, at + 2)? as usize;
    if count > data.len() / 4 {
        return None;
    }
    let read = |index: usize| -> Option<String> {
        let mut pos = base.checked_add(u32_at(data, at + header + index * 4)? as usize)?;
        if utf8 {
            // Dois tamanhos: em caracteres UTF-16 e em bytes; cada um ocupa 1 ou 2 bytes.
            pos += if data.get(pos)? & 0x80 != 0 { 2 } else { 1 };
            let first = *data.get(pos)? as usize;
            let len = if first & 0x80 != 0 {
                pos += 2;
                (first & 0x7f) << 8 | *data.get(pos - 1)? as usize
            } else {
                pos += 1;
                first
            };
            Some(String::from_utf8_lossy(data.get(pos..pos + len)?).into_owned())
        } else {
            let first = u16_at(data, pos)? as usize;
            pos += 2;
            let len = if first & 0x8000 != 0 {
                pos += 2;
                (first & 0x7fff) << 16 | u16_at(data, pos - 2)? as usize
            } else {
                first
            };
            let raw = data.get(pos..pos.checked_add(len * 2)?)?;
            let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            Some(String::from_utf16_lossy(&units))
        }
    };
    Some((0..count).map(|i| read(i).unwrap_or_default()).collect())
}

/// Nomes de atributos cujo texto pode ter sido apagado por ofuscadores.
fn attribute_name(resource: u32) -> Option<&'static str> {
    Some(match resource {
        0x0101_0000 => "theme",
        0x0101_0001 => "label",
        0x0101_0002 => "icon",
        0x0101_0003 => "name",
        0x0101_0006 => "permission",
        0x0101_0009 => "protectionLevel",
        0x0101_000e => "enabled",
        0x0101_000f => "debuggable",
        0x0101_0010 => "exported",
        0x0101_0011 => "process",
        0x0101_0018 => "authorities",
        0x0101_0024 => "value",
        0x0101_0025 => "resource",
        0x0101_0027 => "scheme",
        0x0101_0028 => "host",
        0x0101_020c => "minSdkVersion",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_0270 => "targetSdkVersion",
        0x0101_0271 => "maxSdkVersion",
        0x0101_0280 => "allowBackup",
        0x0101_04ec => "usesCleartextTraffic",
        0x0101_0527 => "networkSecurityConfig",
        0x0101_0572 => "compileSdkVersion",
        _ => return None,
    })
}

fn typed_value(kind: u8, data: u32) -> String {
    match kind {
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x04 => f32::from_bits(data).to_string(),
        0x11 => format!("0x{data:x}"),
        0x12 => (data != 0).to_string(),
        0x1c..=0x1f => format!("#{data:08x}"),
        _ => (data as i32).to_string(),
    }
}

pub fn parse(data: &[u8]) -> Option<Element> {
    if u16_at(data, 0)? != 3 {
        return None;
    }
    let mut at = u16_at(data, 2)? as usize;
    let mut strings = Vec::new();
    let mut resources = Vec::new();
    let mut stack: Vec<Element> = vec![Element::default()];
    while let (Some(kind), Some(size)) = (u16_at(data, at), u32_at(data, at + 4)) {
        let size = size as usize;
        if size < 8 || stack.len() > 200 {
            break;
        }
        match kind {
            0x0001 => strings = string_pool(data, at)?,
            0x0180 => {
                resources = (at + 8..at.saturating_add(size).min(data.len()))
                    .step_by(4)
                    .filter_map(|p| u32_at(data, p))
                    .collect();
            }
            0x0102 => stack.push(start_element(data, at, &strings, &resources)?),
            0x0103 if stack.len() > 1 => {
                let element = stack.pop()?;
                stack.last_mut()?.children.push(element);
            }
            _ => {}
        }
        at = at.checked_add(size)?;
    }
    while stack.len() > 1 {
        let element = stack.pop()?;
        stack.last_mut()?.children.push(element);
    }
    stack.pop()?.children.into_iter().next()
}

fn start_element(data: &[u8], at: usize, strings: &[String], resources: &[u32]) -> Option<Element> {
    let text = |index: u32| strings.get(index as usize).cloned().unwrap_or_default();
    let body = at + u16_at(data, at + 2)? as usize;
    let mut element = Element { name: text(u32_at(data, body + 4)?), ..Element::default() };
    let first = body + u16_at(data, body + 8)? as usize;
    let size = (u16_at(data, body + 10)? as usize).max(20);
    for index in 0..u16_at(data, body + 12)? as usize {
        let p = first + index * size;
        let (Some(name), Some(raw), Some(value)) = (u32_at(data, p + 4), u32_at(data, p + 8), u32_at(data, p + 16))
        else {
            break;
        };
        let kind = *data.get(p + 15)?;
        let known = resources.get(name as usize).and_then(|&id| attribute_name(id));
        let key = known.map_or_else(|| text(name), str::to_string);
        let value = if kind == 3 {
            text(value)
        } else if raw != u32::MAX && kind == 0 {
            text(raw)
        } else {
            typed_value(kind, value)
        };
        element.attrs.push((key, value));
    }
    Some(element)
}
