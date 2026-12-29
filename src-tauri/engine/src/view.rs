//! Monta o que cada tela mostra a partir da `Analysis` e do trabalho salvo da pessoa.

use crate::android::dex;
use crate::model::*;
use crate::native::code::{self, Line};
use crate::store::Project;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const MAX_LINES: usize = 6000;
const MAX_LIST: usize = 5000;

pub struct View<'a> {
    pub analysis: &'a Analysis,
    pub project: &'a Project,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub kind: &'static str,
    pub id: String,
    pub label: String,
}

fn key(id: u64) -> String {
    format!("0x{id:x}")
}

impl View<'_> {
    /// Nome dado pela pessoa ou, na falta dele, o encontrado no arquivo.
    pub fn name(&self, function: &Function) -> String {
        self.project.names.get(&key(function.id)).cloned().unwrap_or_else(|| function.name.clone())
    }

    pub fn owner(&self, from: u64) -> Option<&Function> {
        if self.analysis.native.is_some() {
            self.analysis.function_at(from)
        } else {
            self.analysis.function(from)
        }
    }

    pub fn target(&self, id: u64) -> Option<Target> {
        let a = self.analysis;
        let make = |kind, label| Some(Target { kind, id: key(id), label });
        if let Some(import) = a.import(id) {
            let label = if a.native.is_some() || import.library.is_empty() {
                import.name.clone()
            } else {
                format!("{}.{}", import.library, import.name)
            };
            return make("import", label);
        }
        if let Some(function) = a.function(id) {
            if function.thunk {
                // A ponte só repassa a chamada; o que interessa é a importação do outro lado.
                let slot = a.xrefs.from(id, function.size).iter().find(|x| a.import(x.to).is_some());
                if let Some(slot) = slot {
                    return self.target(slot.to);
                }
            }
            let name = self.name(function);
            return make("function", if a.native.is_some() { name } else { format!("{}.{name}", function.group) });
        }
        if let Some((index, delta)) = a.string_at(id) {
            let text = &a.strings[index];
            let label = if text.source == "UTF-16" {
                text.value.chars().skip(delta as usize / 2).collect()
            } else {
                text.value.get(delta as usize..).unwrap_or(&text.value).to_string()
            };
            return Some(Target { kind: "string", id: index.to_string(), label });
        }
        a.native.as_ref()?;
        let section = a.section_at(id)?;
        if let Some(function) = a.function_at(id) {
            return make("address", format!("{}+0x{:x}", self.name(function), id - function.id));
        }
        make("address", format!("{} 0x{id:x}", section.name))
    }

    /// Quem usa um endereço, agrupado por função.
    pub fn users(&self, id: u64, span: u64) -> Vec<Value> {
        let mut groups: BTreeMap<u64, (u64, usize)> = BTreeMap::new();
        let mut loose = Vec::new();
        for xref in self.analysis.xrefs.to(id, span) {
            match self.owner(xref.from) {
                Some(function) if function.thunk && function.id != id => {
                    // Quem chama a "ponte" é quem realmente usa a importação.
                    for call in self.analysis.xrefs.to(function.id, 1) {
                        if let Some(caller) = self.owner(call.from) {
                            groups.entry(caller.id).or_insert((call.from, 0)).1 += 1;
                        }
                    }
                }
                Some(function) => groups.entry(function.id).or_insert((xref.from, 0)).1 += 1,
                None => loose.push(json!({
                    "id": key(xref.from), "at": key(xref.from), "count": 1, "group": "",
                    "name": self.analysis.section_at(xref.from).map_or(String::new(), |s| format!("{} 0x{:x}", s.name, xref.from)),
                })),
            }
        }
        let mut out: Vec<Value> = groups
            .into_iter()
            .take(MAX_LIST)
            .filter_map(|(id, (at, count))| {
                let function = self.analysis.function(id)?;
                Some(json!({
                    "id": key(id), "at": key(at), "count": count,
                    "name": self.name(function), "group": function.group,
                }))
            })
            .collect();
        out.extend(loose.into_iter().take(200));
        out
    }

    pub fn functions(&self, query: &str, sort: &str, only: &str, decompiled: impl Fn(u64) -> bool) -> Value {
        let query = query.to_lowercase();
        let mut found: Vec<(&Function, String)> = self
            .analysis
            .functions
            .iter()
            .filter_map(|f| {
                let id = key(f.id);
                let keep = match only {
                    "minhas" => self.project.names.contains_key(&id) || self.project.comments.contains_key(&id),
                    "marcadas" => self.project.marks.contains(&id),
                    "descompiladas" => decompiled(f.id),
                    _ => !f.thunk,
                };
                let name = keep.then(|| self.name(f))?;
                let hit = query.is_empty()
                    || name.to_lowercase().contains(&query)
                    || f.name.to_lowercase().contains(&query)
                    || self.analysis.native.is_none() && f.group.to_lowercase().contains(&query)
                    || self.analysis.native.is_some() && id.contains(&query);
                hit.then_some((f, name))
            })
            .collect();
        let total = found.len();
        match sort {
            "nome" => found.sort_by_cached_key(|(f, name)| (name.starts_with("sub_"), name.to_lowercase(), f.id)),
            "tamanho" => found.sort_by_key(|(f, _)| std::cmp::Reverse(f.size)),
            "usos" => found.sort_by_cached_key(|(f, _)| std::cmp::Reverse(self.analysis.xrefs.to(f.id, 1).len())),
            _ => {}
        }
        let items: Vec<Value> = found
            .into_iter()
            .take(MAX_LIST)
            .map(|(f, name)| {
                json!({
                    "id": key(f.id), "name": name, "group": f.group, "size": f.size,
                    "mark": self.project.marks.contains(&key(f.id)), "code": decompiled(f.id),
                })
            })
            .collect();
        json!({ "total": total, "items": items })
    }

    /// Bytes do arquivo já com as alterações da pessoa aplicadas.
    pub fn patched(&self, start: u64, len: usize) -> Vec<u8> {
        let total = self.analysis.bytes.len();
        let from = (start as usize).min(total);
        let to = from.saturating_add(len).min(total);
        let mut out = self.analysis.bytes[from..to].to_vec();
        for (&at, &(_, new)) in self.project.patches.range(from as u64..to as u64) {
            out[at as usize - from] = new;
        }
        out
    }

    pub fn native_lines(&self, function: &Function) -> Vec<Line> {
        let a = self.analysis;
        let (Some(native), Some(offset)) = (&a.native, a.offset_of(function.id)) else {
            return Vec::new();
        };
        let code = self.patched(offset, function.size as usize);
        // Em ARM de 32 bits, tenta Thumb e ARM e fica com o que tiver menos instruções inválidas.
        if native.arch == Arch::Arm {
            let bad =
                |lines: &[Line]| lines.iter().filter(|l| l.op.starts_with("(inv")).count() * 100 / lines.len().max(1);
            let thumb = code::disassemble(&code, function.id, native.arch, 32, true, MAX_LINES);
            let arm = code::disassemble(&code, function.id, native.arch, 32, false, MAX_LINES);
            return if !function.id.is_multiple_of(4) || bad(&thumb) <= bad(&arm) { thumb } else { arm };
        }
        let mut lines = code::disassemble(&code, function.id, native.arch, native.bits, false, MAX_LINES);
        while lines.len() > 1 && lines.last().is_some_and(|l| matches!(l.op.as_str(), "int3" | "nop")) {
            lines.pop();
        }
        lines
    }

    pub fn function(&self, id: u64) -> Option<Value> {
        let a = self.analysis;
        let function = a.function(id)?;
        let own = key(id);
        let (lines, base) = if a.native.is_some() {
            (self.native_lines(function), a.offset_of(id).unwrap_or(0))
        } else {
            let (d, m) = dex::split_id(id);
            let file = a.dex.get(d)?;
            let lines = file.listing(
                d,
                m,
                |other| a.dex_ids.get(d).and_then(|row| row.get(other)).copied().unwrap_or(0),
                MAX_LINES,
            );
            (lines, file.code_offset(m).unwrap_or(0) as u64)
        };
        let raw_dex = a.native.is_none().then(|| dex::split_id(id).0).and_then(|d| a.dex.get(d));
        let mut calls: Vec<Target> = Vec::new();
        let mut texts: Vec<Target> = Vec::new();
        let rendered: Vec<Value> = lines
            .iter()
            .map(|line| {
                let (offset, at) = if a.native.is_some() {
                    (base + (line.va - function.id), key(line.va))
                } else {
                    (base + line.va * 2, format!(":{:04x}", line.va))
                };
                let bytes = match raw_dex {
                    Some(file) => {
                        file.data.get(offset as usize..offset as usize + line.len.min(10)).unwrap_or(&[]).to_vec()
                    }
                    None => self.patched(offset, line.len),
                };
                let local = line
                    .target
                    .is_some_and(|t| a.native.is_some() && t >= function.id && t < function.id + function.size);
                let target = line.target.and_then(|t| {
                    if local && t != function.id {
                        return Some(Target { kind: "local", id: key(t), label: String::new() });
                    }
                    self.target(t)
                });
                if let Some(target) = &target {
                    let list = match target.kind {
                        "string" => Some(&mut texts),
                        "import" | "function" => Some(&mut calls),
                        _ => None,
                    };
                    if let Some(list) = list.filter(|l| !l.iter().any(|t| t.id == target.id)) {
                        list.push(target.clone());
                    }
                }
                let changed =
                    a.native.is_some() && self.project.patches.range(offset..offset + line.len as u64).next().is_some();
                // No DEX a posição recomeça em cada método, então a chave leva o método junto.
                let note = if a.native.is_some() { at.clone() } else { format!("{own}{at}") };
                let place = |at: u64| if a.native.is_some() { key(at) } else { format!(":{at:04x}") };
                let inside = |at: u64| lines.binary_search_by_key(&at, |l| l.va).is_ok();
                let jumps: Vec<String> = line.jumps.iter().copied().filter(|&j| inside(j)).map(place).collect();
                // No DEX o destino do salto não tem id global; leva para a linha do próprio método.
                let target = target.or_else(|| match jumps.as_slice() {
                    [only] => Some(Target { kind: "local", id: only.clone(), label: String::new() }),
                    _ => None,
                });
                json!({
                    "jumps": jumps, "at": at, "offset": offset, "bytes": crate::bytes::hex(&bytes), "op": line.op, "args": line.args,
                    "flow": line.flow, "target": target, "changed": changed,
                    "comment": self.project.comments.get(&note).filter(|_| note != own), "note": note,
                })
            })
            .collect();
        let signature = raw_dex.and_then(|f| f.methods.get(dex::split_id(id).1)).map(|m| {
            let (params, result) = m.signature.trim_start_matches('(').split_once(')').unwrap_or(("", ""));
            format!("{}({}): {}", m.name, dex_params(params).join(", "), dex::pretty_type(result))
        });
        Some(json!({
            "id": own, "name": self.name(function), "originalName": function.name, "group": function.group,
            "size": function.size, "origin": function.origin, "signature": signature,
            "comment": self.project.comments.get(&own), "mark": self.project.marks.contains(&own),
            "lines": rendered, "truncated": lines.len() >= MAX_LINES,
            "callers": self.users(id, 1), "calls": calls, "strings": texts,
        }))
    }

    pub fn strings(&self, query: &str, category: &str, used: bool) -> Value {
        let query = query.to_lowercase();
        let a = self.analysis;
        let mut total = 0;
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut items = Vec::new();
        for (index, text) in a.strings.iter().enumerate() {
            if !query.is_empty() && !text.value.to_lowercase().contains(&query) {
                continue;
            }
            let uses = || text.key.map_or(0, |k| a.xrefs.to(k, a.string_span(text)).len());
            if used && uses() == 0 {
                continue;
            }
            *counts.entry(text.category).or_default() += 1;
            if !category.is_empty() && text.category != category {
                continue;
            }
            total += 1;
            if items.len() < MAX_LIST {
                items.push(json!({
                    "index": index, "value": text.value.chars().take(400).collect::<String>(), "category": text.category,
                    "source": text.source, "offset": text.offset,
                    "address": text.key.filter(|_| a.native.is_some()).map(key), "uses": uses(),
                }));
            }
        }
        json!({ "total": total, "counts": counts, "items": items })
    }

    pub fn string(&self, index: usize) -> Option<Value> {
        let a = self.analysis;
        let text = a.strings.get(index)?;
        Some(json!({
            "index": index, "value": text.value, "category": text.category, "source": text.source,
            "offset": text.offset, "address": text.key.filter(|_| a.native.is_some()).map(key),
            "now": self.edited_text(text),
            "users": text.key.map_or(Vec::new(), |k| self.users(k, a.string_span(text))),
        }))
    }

    /// Bytes que o texto ocupa no arquivo.
    pub fn text_range(&self, text: &Text) -> Option<(u64, usize)> {
        let len = match text.source.as_str() {
            "ASCII" => text.value.len(),
            "UTF-16" => text.value.chars().count() * 2,
            _ => return None,
        };
        Some((text.offset?, len))
    }

    /// Como o texto ficou depois das alterações da pessoa, se houver alguma nele.
    pub fn edited_text(&self, text: &Text) -> Option<String> {
        let (offset, len) = self.text_range(text)?;
        self.project.patches.range(offset..offset + len as u64).next()?;
        let bytes = self.patched(offset, len);
        let plain: Vec<u8> = if text.source == "UTF-16" { bytes.into_iter().step_by(2).collect() } else { bytes };
        let end = plain.iter().position(|&b| b == 0).unwrap_or(plain.len());
        Some(if text.source == "UTF-16" {
            plain[..end].iter().map(|&b| char::from(b)).collect()
        } else {
            String::from_utf8_lossy(&plain[..end]).into_owned()
        })
    }

    pub fn imports(&self) -> Value {
        let a = self.analysis;
        let imports: Vec<Value> = a
            .imports
            .iter()
            .map(
                |i| json!({ "id": key(i.id), "library": i.library, "name": i.name, "uses": a.xrefs.to(i.id, 1).len() }),
            )
            .collect();
        json!({ "imports": imports, "exports": a.exports })
    }
}

fn dex_params(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let dims = rest.chars().take_while(|&c| c == '[').count();
        let end = if rest[dims..].starts_with('L') {
            rest.find(';').map_or(rest.len(), |at| at + 1)
        } else {
            rest.char_indices().nth(dims + 1).map_or(rest.len(), |(at, _)| at)
        };
        out.push(dex::pretty_type(&rest[..end]));
        rest = &rest[end..];
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn separa_parametros_do_dex() {
        assert_eq!(
            super::dex_params("ILjava/lang/String;[B[[Lx/Y;J"),
            ["int", "java.lang.String", "byte[]", "x.Y[][]", "long"]
        );
    }
}
