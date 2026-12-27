//! Relatório em HTML, Markdown ou JSON.

use crate::model::*;
use crate::store::{now, Project};
use crate::view::View;
use serde_json::{json, Value};

const NETWORK: &[&str] = &["url", "ip", "dominio", "email"];

fn level(level: &str) -> &str {
    match level {
        "alto" => "Alto",
        "atencao" => "Atenção",
        _ => "Informação",
    }
}

fn worked<'a>(view: &'a View) -> Vec<(&'a Function, String, &'a str)> {
    let project: &Project = view.project;
    view.analysis
        .functions
        .iter()
        .filter_map(|f| {
            let id = format!("0x{:x}", f.id);
            let touched =
                project.names.contains_key(&id) || project.comments.contains_key(&id) || project.marks.contains(&id);
            touched.then(|| (f, view.name(f), project.comments.get(&id).map_or("", String::as_str)))
        })
        .collect()
}

fn network(a: &Analysis) -> Vec<&str> {
    let mut list: Vec<&str> =
        a.strings.iter().filter(|s| NETWORK.contains(&s.category)).map(|s| s.value.as_str()).collect();
    list.sort_unstable();
    list.dedup();
    list.truncate(300);
    list
}

pub fn json(view: &View, yara: &[Value]) -> String {
    let a = view.analysis;
    let functions: Vec<_> = worked(view)
        .into_iter()
        .map(|(f, name, comment)| json!({ "address": format!("0x{:x}", f.id), "name": name, "original": f.name, "comment": comment }))
        .collect();
    let value = json!({
        "generatedAt": now(), "file": a.name, "kind": a.kind, "size": a.bytes.len(),
        "md5": a.md5, "sha1": a.sha1, "sha256": a.sha256,
        "facts": a.facts, "protections": a.protections, "sections": a.sections, "findings": a.findings,
        "network": network(a), "yara": yara, "imports": a.imports, "exports": a.exports,
        "functions": functions, "notes": view.project.notes, "patches": view.project.patches,
    });
    serde_json::to_string_pretty(&value).unwrap_or_default()
}

pub fn markdown(view: &View, yara: &[Value]) -> String {
    let a = view.analysis;
    let cell = |text: &str| text.replace('|', "\\|").replace(['\n', '\r'], " ");
    let mut out = format!("# Análise de {}\n\n", a.name);
    let mut table = |title: &str, head: &str, rows: Vec<String>| {
        if !rows.is_empty() {
            let columns = head.matches('|').count() - 1;
            out += &format!("## {title}\n\n{head}\n|{}\n{}\n\n", "---|".repeat(columns), rows.join("\n"));
        }
    };
    let mut identity = vec![
        format!("| Formato | {} |", a.kind.label()),
        format!("| Tamanho | {} bytes |", a.bytes.len()),
        format!("| MD5 | `{}` |", a.md5),
        format!("| SHA-1 | `{}` |", a.sha1),
        format!("| SHA-256 | `{}` |", a.sha256),
    ];
    identity.extend(a.facts.iter().chain(&a.protections).map(|f| format!("| {} | {} |", f.label, cell(&f.value))));
    table("Identificação", "| Campo | Valor |", identity);
    table(
        "Seções",
        "| Nome | Endereço | Tamanho | Permissões | Entropia |",
        a.sections
            .iter()
            .map(|s| format!("| {} | 0x{:x} | {} | {} | {:.2} |", s.name, s.va, s.size, s.perms, s.entropy))
            .collect(),
    );
    table(
        "Funções analisadas",
        "| Função | Endereço | Comentário |",
        worked(view)
            .iter()
            .map(|(f, name, note)| format!("| `{}` | 0x{:x} | {} |", cell(name), f.id, cell(note)))
            .collect(),
    );
    let comments = view.project.comments.iter().filter_map(|(id, text)| {
        let (function, at) = id.split_once(':').unwrap_or((id, ""));
        let owner = view.owner(parse_addr(function)?)?;
        let place = if at.is_empty() { id.clone() } else { format!(":{at}") };
        (format!("0x{:x}", owner.id) != *id)
            .then(|| format!("| `{}` | {place} | {} |", cell(&view.name(owner)), cell(text)))
    });
    table("Comentários no código", "| Função | Instrução | Comentário |", comments.collect());
    let rules = yara.iter().map(|m| {
        let hits: Vec<&str> =
            m["hits"].as_array().into_iter().flatten().filter_map(|h| h["preview"].as_str()).take(5).collect();
        let place = m["place"].as_str().filter(|p| !p.is_empty()).unwrap_or("arquivo");
        format!("| {} | {place} | {} |", m["rule"].as_str().unwrap_or(""), cell(&hits.join(", ")))
    });
    table("Regras YARA que bateram", "| Regra | Onde | Trechos |", rules.collect());
    if !a.findings.is_empty() {
        out += "## Sinais encontrados\n\n";
        for f in &a.findings {
            out += &format!("### {} ({})\n\n{}\n\n", f.title, level(f.level), f.explain);
            for e in &f.evidence {
                out += &format!("- `{}`\n", e.label.replace('`', "'"));
            }
            out += "\n";
        }
    }
    let hosts = network(a);
    if !hosts.is_empty() {
        out += "## Endereços de rede nos textos\n\n";
        out += &hosts.iter().map(|h| format!("- `{h}`\n")).collect::<String>();
        out += "\n";
    }
    if !view.project.patches.is_empty() {
        out += "## Alterações feitas\n\n| Posição | Original | Novo |\n|---|---|---|\n";
        for (at, (old, new)) in &view.project.patches {
            out += &format!("| 0x{at:x} | {old:02x} | {new:02x} |\n");
        }
        out += "\n";
    }
    if !view.project.notes.trim().is_empty() {
        out += &format!("## Anotações\n\n{}\n\n", view.project.notes.trim());
    }
    out + "Gerado pelo Sentinel Lab. Triagem estática: os sinais são indícios e não provam que o arquivo é malicioso.\n"
}

/// Converte só o Markdown que `markdown` gera; não é um conversor genérico.
pub fn html(view: &View, yara: &[Value]) -> String {
    let mut body = String::new();
    let mut open = "";
    let mut header = false;
    for line in markdown(view, yara).lines() {
        let kind = if line.starts_with("- ") {
            "ul"
        } else if line.starts_with('|') {
            "table"
        } else {
            ""
        };
        if kind != open {
            if !open.is_empty() {
                body += &format!("</{open}>\n");
            }
            if !kind.is_empty() {
                body += &format!("<{kind}>\n");
            }
            open = kind;
            header = kind == "table";
        }
        if let Some(text) = line.strip_prefix("### ") {
            body += &format!("<h3>{}</h3>\n", inline(text));
        } else if let Some(text) = line.strip_prefix("## ") {
            body += &format!("<h2>{}</h2>\n", inline(text));
        } else if let Some(text) = line.strip_prefix("# ") {
            body += &format!("<h1>{}</h1>\n", inline(text));
        } else if let Some(text) = line.strip_prefix("- ") {
            body += &format!("<li>{}</li>\n", inline(text));
        } else if line.starts_with("|---") {
            header = false;
        } else if kind == "table" {
            let tag = if header { "th" } else { "td" };
            let row = line.trim_matches('|').replace("\\|", "\u{1}");
            let cells: String =
                row.split('|').map(|c| format!("<{tag}>{}</{tag}>", inline(&c.trim().replace('\u{1}', "|")))).collect();
            body += &format!("<tr>{cells}</tr>\n");
        } else if !line.is_empty() {
            body += &format!("<p>{}</p>\n", inline(line));
        }
    }
    if !open.is_empty() {
        body += &format!("</{open}>\n");
    }
    format!(
        "<!doctype html>\n<html lang=\"pt-BR\">\n<head>\n<meta charset=\"utf-8\">\n<title>{}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n{body}</body>\n</html>\n",
        escape(&format!("Análise de {}", view.analysis.name))
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn inline(text: &str) -> String {
    let escaped = escape(text);
    let mut out = String::new();
    for (index, part) in escaped.split('`').enumerate() {
        if index % 2 == 1 {
            out += &format!("<code>{part}</code>");
        } else {
            out += part;
        }
    }
    out
}

const STYLE: &str = "body{font:15px/1.55 'Segoe UI',system-ui,sans-serif;color:#1d2230;background:#fff;max-width:900px;margin:40px auto;padding:0 24px}\
h1{font-size:26px;overflow-wrap:anywhere}h2{font-size:19px;margin-top:36px;border-bottom:1px solid #d5d9e2;padding-bottom:6px}h3{font-size:16px;margin-bottom:4px}\
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:6px 12px 6px 0;border-bottom:1px solid #e6e9ef;vertical-align:top;overflow-wrap:anywhere}\
code{font:13px Consolas,monospace;background:#f1f3f7;padding:1px 5px;border-radius:3px;overflow-wrap:anywhere}\
@media print{body{margin:0}h2{break-after:avoid}}";
