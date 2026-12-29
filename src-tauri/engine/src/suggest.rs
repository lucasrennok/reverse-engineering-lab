//! Sugere nomes para funções que não têm um, a partir dos textos e das APIs que elas usam.
//! Cada sugestão traz o motivo; quem decide é a pessoa.

use crate::model::*;
use crate::rules::base_name;
use crate::view::View;
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

const MAX_LIST: usize = 3000;
/// Uma API usada em mais lugares que isto não diferencia ninguém.
const COMMON: usize = 12;

/// Aparecem em todo programa e não dizem o que a função faz.
const NOISE: &[&str] = &[
    "GetLastError",
    "SetLastError",
    "EnterCriticalSection",
    "LeaveCriticalSection",
    "InitializeCriticalSection",
    "HeapAlloc",
    "HeapFree",
    "HeapReAlloc",
    "GetProcessHeap",
    "LocalFree",
    "LocalAlloc",
    "GlobalFree",
    "CloseHandle",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "strlen",
    "strcmp",
    "strncmp",
    "strcpy",
    "strcat",
    "abort",
    "exit",
    "__stack_chk_fail",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "_Unwind_Resume",
    "__errno_location",
    "_errno",
    "_CxxThrowException",
    "toString",
    "append",
    "equals",
    "hashCode",
    "valueOf",
    "get",
    "put",
    "add",
    "remove",
    "size",
    "length",
    "isEmpty",
    "next",
    "hasNext",
    "iterator",
    "close",
    "charAt",
    "substring",
    "getClass",
    "printStackTrace",
    "intValue",
    "longValue",
    "booleanValue",
    "StringBuilder",
    "StringBuffer",
    "stdin",
    "stdout",
    "stderr",
    "clone",
    "contains",
];

/// Nomes de duas letras que gente de verdade usa.
const SHORT_WORDS: &[&str] = &["of", "to", "on", "or", "go", "is", "id", "at", "in", "up", "do", "ok", "no", "by"];

/// "Conta::saca: falhou", "[le_config] abriu", "leConfig(): erro".
static OWN_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[?(?:[A-Za-z_]\w*\.)*((?:[A-Za-z_]\w*::)*~?[A-Za-z_]\w{2,60})(?:\(\))?(?:\]|: |:$|\(\)| - | failed| falhou| error)")
        .expect("regra de nome válida")
});

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Suggestion {
    pub id: String,
    pub name: String,
    pub group: String,
    pub suggestion: String,
    pub reason: String,
    /// "forte" quando o próprio programa diz o nome, "media" ou "fraca".
    pub level: &'static str,
}

fn automatic(a: &Analysis, f: &Function) -> bool {
    if f.thunk {
        return false;
    }
    if a.native.is_some() {
        return f.name.starts_with("sub_");
    }
    f.name.len() <= 2 && f.name.starts_with(|c: char| c.is_ascii_alphabetic()) && !SHORT_WORDS.contains(&&*f.name)
}

pub fn list(view: &View) -> Vec<Suggestion> {
    let a = view.analysis;
    let mut taken: HashSet<String> = a.functions.iter().map(|f| view.name(f)).collect();
    let mut users: HashMap<u64, usize> = HashMap::new();
    let mut found: Vec<(usize, usize, Suggestion)> = Vec::new();
    for f in &a.functions {
        let id = format!("0x{:x}", f.id);
        if !automatic(a, f) || view.project.names.contains_key(&id) || view.project.refused.contains(&id) {
            continue;
        }
        if let Some((level, name, reason)) = suggest(a, f, &mut users) {
            let order = ["forte", "media", "fraca"].iter().position(|l| *l == level).unwrap_or(2);
            let suggestion =
                Suggestion { id, name: f.name.clone(), group: f.group.clone(), suggestion: name, reason, level };
            found.push((order, a.xrefs.to(f.id, 1).len(), suggestion));
        }
    }
    // As mais certas primeiro e, entre elas, as mais usadas: é onde um nome ajuda mais.
    found.sort_by_key(|(order, uses, _)| (*order, std::cmp::Reverse(*uses)));
    found.truncate(MAX_LIST);
    let mut out: Vec<Suggestion> = found.into_iter().map(|(_, _, item)| item).collect();
    for item in &mut out {
        let base = item.suggestion.clone();
        let mut number = 2;
        while !taken.insert(item.suggestion.clone()) {
            item.suggestion = format!("{base}_{number}");
            number += 1;
        }
    }
    out
}

/// Em quantos lugares a importação é usada, contando quem passa pela função-ponte.
fn popularity(a: &Analysis, id: u64, cache: &mut HashMap<u64, usize>) -> usize {
    *cache.entry(id).or_insert_with(|| {
        a.xrefs
            .to(id, 1)
            .iter()
            .map(|x| match a.function_at(x.from).filter(|f| f.thunk && a.native.is_some()) {
                Some(bridge) => a.xrefs.to(bridge.id, 1).len(),
                None => 1,
            })
            .sum()
    })
}

fn suggest(a: &Analysis, f: &Function, users: &mut HashMap<u64, usize>) -> Option<(&'static str, String, String)> {
    let span = if a.native.is_some() { f.size } else { 1 };
    let (mut imports, mut texts): (Vec<&Import>, Vec<&Text>) = (Vec::new(), Vec::new());
    let mut internal = 0;
    for xref in a.xrefs.from(f.id, span) {
        let bridge = a.function(xref.to).filter(|other| other.thunk);
        let target = bridge
            .and_then(|other| {
                a.xrefs.from(other.id, other.size).iter().map(|x| x.to).find(|&to| a.import(to).is_some())
            })
            .unwrap_or(xref.to);
        if let Some(import) = a.import(target) {
            if !imports.iter().any(|known| known.id == import.id) {
                imports.push(import);
            }
        } else if let Some((index, _)) = a.string_at(target) {
            let text = &a.strings[index];
            // Um texto usado por muita gente é genérico.
            if text.key.is_some_and(|key| a.xrefs.to(key, a.string_span(text)).len() <= 3) {
                texts.push(text);
            }
        } else if xref.kind == RefKind::Call {
            internal += 1;
        }
    }

    for text in &texts {
        let Some(name) = OWN_NAME.captures(&text.value).and_then(|c| c.get(1)) else { continue };
        if compound(name.as_str()) {
            return Some((
                "forte",
                name.as_str().into(),
                format!("O texto \"{}\" começa com esse nome", short(&text.value)),
            ));
        }
    }

    let api = |import: &Import| match import.name.as_str() {
        "<init>" => import.library.rsplit(['.', '$']).next().unwrap_or("").to_string(),
        name if a.native.is_some() => base_name(name).trim_matches('_').to_string(),
        name => name.to_string(),
    };
    let best = imports
        .iter()
        .filter(|import| !NOISE.contains(&base_name(&import.name)) && identifier(&api(import)))
        .map(|import| (popularity(a, import.id, users), *import))
        .filter(|(count, _)| *count <= COMMON)
        .min_by_key(|(count, import)| (*count, import.id));
    let text = texts
        .iter()
        .filter(|text| text.category != "outro" && text.category != "mensagem")
        .chain(texts.iter().filter(|text| text.category == "mensagem"))
        .find_map(|text| Some((slug(&text.value)?, text)));

    if let Some((count, import)) = best {
        let api = api(import);
        let verb = if import.name == "<init>" { "cria" } else { "usa" };
        if imports.len() == 1 && internal == 0 && texts.is_empty() && f.size <= 96 && a.native.is_some() {
            return Some(("media", format!("chama_{api}"), format!("Só repassa a chamada para {api}")));
        }
        return Some(match text {
            Some((slug, text)) => (
                if count <= 4 { "media" } else { "fraca" },
                format!("{verb}_{api}_{slug}"),
                format!("Usa {api} e o texto \"{}\"", short(&text.value)),
            ),
            None => ("fraca", format!("{verb}_{api}"), format!("Usa {api}, que aparece em poucos lugares ({count})")),
        });
    }
    let (slug, text) = text?;
    Some(("fraca", format!("texto_{slug}"), format!("Usa o texto \"{}\"", short(&text.value))))
}

/// Nome de código, e não uma palavra solta como "error" ou "usage".
fn compound(name: &str) -> bool {
    name.contains("::")
        || name.trim_matches('_').contains('_')
        || name.as_bytes().windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

fn identifier(name: &str) -> bool {
    name.len() >= 3 && name.len() <= 60 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn short(text: &str) -> String {
    let line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(60).collect();
    if text.chars().count() > 60 {
        line + "..."
    } else {
        line
    }
}

/// Até três palavras do texto, prontas para entrar em um nome.
fn slug(text: &str) -> Option<String> {
    let text = text.split_once("://").map_or(text, |(_, rest)| rest);
    let words: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.len() >= 3 && word.len() <= 20 && word.chars().any(|c| c.is_ascii_alphabetic()))
        .take(3)
        .map(str::to_lowercase)
        .collect();
    (!words.is_empty()).then(|| words.join("_"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconhece_o_nome_dentro_da_mensagem() {
        let name = |text: &str| {
            OWN_NAME.captures(text).map(|c| c[1].to_string()).filter(|name| compound(name)).unwrap_or_default()
        };
        assert_eq!(name("le_config: arquivo não encontrado"), "le_config");
        assert_eq!(name("Conta::saca failed"), "Conta::saca");
        assert_eq!(name("[enviaDados] pronto"), "enviaDados");
        assert_eq!(name("Agenda.leEventos() - falhou"), "leEventos");
        for other in ["error: falhou", "https://a.com", "usage: x", "uma frase qualquer", "chave_x=1"] {
            assert_eq!(name(other), "", "{other}");
        }
    }

    #[test]
    fn texto_vira_parte_de_nome() {
        assert_eq!(slug("https://api.exemplo.com/v1/login").unwrap(), "api_exemplo_com");
        assert_eq!(slug("Senha incorreta!").unwrap(), "senha_incorreta");
        assert_eq!(slug("%d %s"), None);
    }
}
