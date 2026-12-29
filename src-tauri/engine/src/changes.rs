//! Tudo o que a pessoa mudou na amostra, em itens que podem ser desfeitos um a um.

use crate::bytes::hex;
use crate::model::*;
use crate::native::code::{self, Line};
use crate::store::Project;
use crate::view::View;
use serde::Serialize;
use serde_json::{json, Value};
use similar::{Algorithm, DiffOp};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const MAX_ITEMS: usize = 2000;
const SHOWN_BYTES: usize = 32;
const SHOWN_LINES: usize = 12;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    /// "codigo", "texto" ou "bytes".
    pub kind: &'static str,
    pub offset: u64,
    pub len: usize,
    pub before: String,
    pub after: String,
    /// Função, seção ou posição em que fica.
    pub place: String,
    pub go: Value,
}

/// Junta os bytes alterados em itens com sentido: a instrução, o texto ou a sequência de bytes.
pub fn list(view: &View) -> Vec<Change> {
    let a = view.analysis;
    let untouched = Project::default();
    let original = View { analysis: a, project: &untouched };
    let mut listings: HashMap<u64, Vec<Line>> = HashMap::new();
    let mut ranges: Vec<(u64, usize, usize)> = Vec::new();
    if !view.project.patches.is_empty() {
        let range = |(index, text)| view.text_range(text).map(|(offset, len)| (offset, len, index));
        ranges = a.strings.iter().enumerate().filter_map(range).collect();
        ranges.sort_unstable();
    }
    let mut out: Vec<Change> = Vec::new();
    let mut done = 0;
    for &at in view.project.patches.keys() {
        if at < done {
            continue;
        }
        if out.len() >= MAX_ITEMS {
            break;
        }
        let change = instruction(view, &original, at, &mut listings)
            .or_else(|| {
                let near = ranges.partition_point(|&(offset, _, _)| offset <= at).checked_sub(1)?;
                let (offset, len, index) = ranges[near];
                let text = &a.strings[index];
                (at < offset + len as u64).then(|| Change {
                    kind: "texto",
                    offset,
                    len,
                    before: text.value.clone(),
                    after: view.edited_text(text).unwrap_or_default(),
                    place: format!("posição 0x{offset:x}"),
                    go: json!({ "page": "textos", "index": index }),
                })
            })
            .unwrap_or_else(|| {
                let len = (at..).take_while(|next| view.project.patches.contains_key(next)).count();
                let show = |bytes: Vec<u8>| {
                    let text = hex(&bytes[..bytes.len().min(SHOWN_BYTES)]);
                    let spaced: Vec<&str> = (0..text.len() / 2).map(|i| &text[i * 2..i * 2 + 2]).collect();
                    spaced.join(" ") + if bytes.len() > SHOWN_BYTES { " ..." } else { "" }
                };
                Change {
                    kind: "bytes",
                    offset: at,
                    len,
                    before: show(original.patched(at, len)),
                    after: show(view.patched(at, len)),
                    place: format!("posição 0x{at:x}"),
                    go: json!({ "page": "bytes", "offset": at, "len": len }),
                }
            });
        done = change.offset + change.len as u64;
        out.push(change);
    }
    out
}

fn instruction(view: &View, original: &View, at: u64, listings: &mut HashMap<u64, Vec<Line>>) -> Option<Change> {
    let a = view.analysis;
    let native = a.native.as_ref()?;
    let va = a.va_of(at)?;
    let function = a.function_at(va)?;
    let lines = listings.entry(function.id).or_insert_with(|| original.native_lines(function));
    let first = lines.partition_point(|line| line.va <= va).checked_sub(1)?;
    if va >= lines[first].va + lines[first].len as u64 {
        return None;
    }
    let start = lines[first].va;
    let offset = a.offset_of(start)?;
    // Uma instrução nova maior que a antiga invade a seguinte; o item cresce até as duas terminarem juntas.
    let mut last = first;
    let (len, after) = loop {
        let len = (lines[last].va + lines[last].len as u64 - start) as usize;
        let thumb = lines[last].len == 2 && native.arch == Arch::Arm;
        let mut read = 0;
        let mut texts = Vec::new();
        for line in code::disassemble(&view.patched(offset, len + 16), start, native.arch, native.bits, thumb, len) {
            if read >= len {
                break;
            }
            read += line.len;
            texts.push(show(&line));
        }
        if read <= len || last + 1 >= lines.len() || last - first >= 15 {
            break (len, texts);
        }
        last += 1;
    };
    Some(Change {
        kind: "codigo",
        offset,
        len,
        before: join(lines[first..=last].iter().map(show).collect()),
        after: join(after),
        place: format!("{} em 0x{start:x}", view.name(function)),
        go: json!({ "page": "codigo", "id": format!("0x{:x}", function.id), "at": format!("0x{start:x}") }),
    })
}

fn show(line: &Line) -> String {
    format!("{} {}", line.op, line.args).trim_end().to_string()
}

/// Repetições viram uma contagem: "nop (5 vezes)".
fn join(list: Vec<String>) -> String {
    let mut groups: Vec<(String, usize)> = Vec::new();
    for text in list {
        match groups.last_mut() {
            Some((last, count)) if *last == text => *count += 1,
            _ => groups.push((text, 1)),
        }
    }
    let parts: Vec<String> = groups
        .into_iter()
        .map(|(text, count)| if count > 1 { format!("{text} ({count} vezes)") } else { text })
        .collect();
    parts.join("\n")
}

/// O que mudou em um arquivo extraído pelo Apktool, com as primeiras linhas de cada lado.
pub fn file(backup: &Path, edited: &Path, path: &str) -> Value {
    let read = |root: &Path| {
        fs::read(root.join(path)).map(|bytes| String::from_utf8_lossy(&bytes).into_owned()).unwrap_or_default()
    };
    let (old, new) = (read(backup), read(edited));
    let (old, new): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let (mut before, mut after, mut first) = (Vec::new(), Vec::new(), None);
    for op in similar::capture_diff_slices(Algorithm::Myers, &old, &new) {
        if matches!(op, DiffOp::Equal { .. }) {
            continue;
        }
        first.get_or_insert(op.new_range().start + 1);
        before.extend(&old[op.old_range()]);
        after.extend(&new[op.new_range()]);
    }
    let cut = |list: &[&str]| {
        let mut text = list.iter().take(SHOWN_LINES).map(|line| line.trim_end()).collect::<Vec<_>>().join("\n");
        if list.len() > SHOWN_LINES {
            text += &format!("\n... mais {} linhas", list.len() - SHOWN_LINES);
        }
        text
    };
    json!({
        "kind": "arquivo", "path": path, "place": path, "before": cut(&before), "after": cut(&after),
        "go": { "page": "codigo", "tool": "apktool", "path": path, "line": first },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeticoes_viram_contagem() {
        let list = ["nop", "nop", "ret"].map(String::from).to_vec();
        assert_eq!(join(list), "nop (2 vezes)\nret");
    }

    #[test]
    fn arquivo_mostra_so_as_linhas_que_mudaram() {
        let dir = std::env::temp_dir().join(format!("sentinel-mudou-{}", std::process::id()));
        for (root, text) in [("a", "um\ndois\ntrês\n"), ("b", "um\n2\ntrês\n")] {
            fs::create_dir_all(dir.join(root)).unwrap();
            fs::write(dir.join(root).join("x.smali"), text).unwrap();
        }
        let change = file(&dir.join("a"), &dir.join("b"), "x.smali");
        assert_eq!((&change["before"], &change["after"]), (&json!("dois"), &json!("2")));
        assert_eq!(change["go"]["line"], 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
