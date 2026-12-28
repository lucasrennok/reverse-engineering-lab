//! Regras YARA da pessoa: arquivos `.yar`, conferência de erros, varredura da amostra e
//! trechos prontos a partir do que ela encontrou na análise.

use crate::error::{AppError, Result};
use crate::model::*;
use crate::native::code;
use boreal::compiler::{CompilerBuilder, CompilerParams};
use boreal::scanner::ScanParams;
use boreal::{Compiler, Scanner};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const AREA: &str = "Regras YARA";
const MAX_HITS: usize = 50;
const TIME_LIMIT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Problem {
    /// Começa em 1; 0 quando a ferramenta não diz o lugar.
    pub line: usize,
    pub text: String,
}

fn compiler() -> Compiler {
    let mut compiler = CompilerBuilder::new().build();
    // Regras copiadas da internet não podem ler outros arquivos do computador.
    compiler.set_params(CompilerParams::default().disable_includes(true));
    compiler
}

/// Compila o texto. No erro, diz a linha para o editor mostrar.
fn compile(text: &str) -> std::result::Result<Scanner, Problem> {
    let mut compiler = compiler();
    if let Err(error) = compiler.add_rules_str(text) {
        let diagnostic = error.to_diagnostic();
        let line = diagnostic.labels.first().map_or(0, |label| {
            let end = label.range.start.min(text.len());
            text.as_bytes()[..end].iter().filter(|&&b| b == b'\n').count() + 1
        });
        let label = diagnostic.labels.first().map(|l| l.message.clone()).filter(|m| !m.is_empty());
        let text = match label {
            Some(label) if label != diagnostic.message => format!("{}: {label}", diagnostic.message),
            _ => diagnostic.message.clone(),
        };
        let text = if text == "syntax error" {
            "o YARA não entendeu este trecho. Confira nomes, aspas e chaves aqui e na linha de cima".into()
        } else {
            text
        };
        return Err(Problem { line, text });
    }
    let mut scanner = compiler.finalize();
    let params = ScanParams::default()
        .compute_full_matches(true)
        .string_max_nb_matches(MAX_HITS as u32)
        .match_max_length(64)
        .timeout_duration(Some(TIME_LIMIT));
    scanner.set_scan_params(params);
    Ok(scanner)
}

/// Erro, se houver, e os nomes das regras.
pub fn check(text: &str) -> Value {
    match compile(text) {
        Ok(scanner) => json!({ "problem": null, "rules": scanner.rules().map(|r| r.name).collect::<Vec<_>>() }),
        Err(problem) => json!({ "problem": problem, "rules": [] }),
    }
}

/// Um arquivo de regras já compilado. Vale a pena guardar quando são muitas amostras.
pub struct Ready {
    file: String,
    scanner: Scanner,
}

impl Ready {
    pub fn new(file: &str, text: &str) -> Result<Self> {
        let scanner = compile(text).map_err(|problem| {
            AppError::new(AREA, format!("{file} tem um erro na linha {}", problem.line))
                .detail(problem.text)
                .hint("Abra a página Regras para corrigir.")
                .page("regras")
        })?;
        Ok(Self { file: file.into(), scanner })
    }

    pub fn rules(&self) -> Vec<String> {
        self.scanner.rules().map(|rule| rule.name.to_string()).collect()
    }
}

/// Procura no arquivo e, em pacotes, também no DEX e no manifesto, que ficam compactados dentro dele.
pub fn scan(analysis: &Analysis, rules: &Ready) -> Result<Vec<Value>> {
    let Ready { file, scanner } = rules;
    let mut out = Vec::new();
    let mut run = |data: &[u8], place: &str| -> Result<()> {
        let result = scanner.scan_mem(data).map_err(|(error, _)| {
            AppError::new(AREA, format!("{file} não terminou a tempo"))
                .detail(error)
                .hint("Expressões muito abertas, como .* ou bytes curtos demais, deixam a busca lenta.")
                .page("regras")
        })?;
        for rule in &result.rules {
            let meta: Vec<Value> = rule
                .metadatas
                .iter()
                .map(|m| {
                    let value = match m.value {
                        boreal::MetadataValue::Bytes(symbol) => {
                            String::from_utf8_lossy(scanner.get_bytes_symbol(symbol)).into_owned()
                        }
                        boreal::MetadataValue::Integer(number) => number.to_string(),
                        boreal::MetadataValue::Boolean(on) => on.to_string(),
                    };
                    json!([scanner.get_string_symbol(m.name), value])
                })
                .collect();
            let tags: Vec<&str> = rule.tags.iter().map(|t| scanner.get_string_symbol(*t)).collect();
            let hits: Vec<Value> = rule
                .matches
                .iter()
                .flat_map(|group| group.matches.iter().map(move |hit| (group.name, hit)))
                .take(MAX_HITS)
                .map(|(name, hit)| {
                    json!({
                        "name": format!("${name}"), "offset": hit.offset, "len": hit.length,
                        "preview": preview(&hit.data),
                    })
                })
                .collect();
            out.push(json!({
                "file": file, "rule": rule.name, "tags": tags, "meta": meta, "place": place, "hits": hits,
            }));
        }
        Ok(())
    };
    run(&analysis.bytes, "")?;
    if !analysis.dex.is_empty() && analysis.kind != Kind::Dex {
        for dex in &analysis.dex {
            run(&dex.data, &dex.name)?;
        }
    }
    if let Some(package) = analysis.package.as_ref().filter(|p| !p.manifest.is_empty()) {
        run(package.manifest.as_bytes(), "AndroidManifest.xml")?;
    }
    Ok(out)
}

/// Texto quando os bytes são legíveis; hexadecimal quando não são.
fn preview(data: &[u8]) -> String {
    let plain = |b: &u8| (0x20..0x7f).contains(b);
    if !data.is_empty() && data.iter().all(plain) {
        return String::from_utf8_lossy(data).into_owned();
    }
    let wide = data.len() >= 4 && data.as_chunks::<2>().0.iter().all(|pair| plain(&pair[0]) && pair[1] == 0);
    if wide {
        return data.iter().step_by(2).map(|&b| char::from(b)).collect();
    }
    data.iter().take(24).map(|b| format!("{b:02x} ")).collect::<String>().trim_end().to_string()
}

// ---- Arquivos ----------------------------------------------------------

pub struct Rules {
    pub dir: PathBuf,
}

impl Rules {
    fn path(&self, name: &str) -> Result<PathBuf> {
        let ok = !name.trim().is_empty()
            && name.chars().count() <= 60
            && name.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'));
        if ok {
            Ok(self.dir.join(format!("{name}.yar")))
        } else {
            Err(AppError::new(AREA, "Use só letras, números, espaço, - e _ no nome (até 60 caracteres)"))
        }
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "yar"))
            .filter_map(|path| Some(path.file_stem()?.to_str()?.to_string()))
            .collect();
        names.sort_by_key(|name| name.to_lowercase());
        names
    }

    pub fn read(&self, name: &str) -> Result<String> {
        fs::read_to_string(self.path(name)?)
            .map_err(|e| AppError::new(AREA, format!("Não foi possível ler {name}")).detail(e))
    }

    pub fn save(&self, name: &str, text: &str, new: bool) -> Result<()> {
        let path = self.path(name)?;
        if new && path.exists() {
            return Err(AppError::new(AREA, format!("Já existe um arquivo chamado {name}")));
        }
        fs::create_dir_all(&self.dir)
            .and_then(|()| fs::write(path, text))
            .map_err(|e| AppError::new(AREA, format!("Não foi possível salvar {name}")).detail(e))
    }

    pub fn delete(&self, name: &str) -> Result<()> {
        fs::remove_file(self.path(name)?)
            .map_err(|e| AppError::new(AREA, format!("Não foi possível apagar {name}")).detail(e))
    }

    pub fn list(&self) -> Vec<Value> {
        self.names()
            .into_iter()
            .map(|name| {
                let status = self.read(&name).map_or_else(|_| check(""), |text| check(&text));
                json!({ "name": name, "problem": status["problem"], "rules": status["rules"] })
            })
            .collect()
    }

    /// Regras salvas prontas para uso. Um arquivo com problema não impede os outros.
    pub fn ready(&self) -> (Vec<Ready>, Vec<AppError>) {
        let (mut ready, mut problems) = (Vec::new(), Vec::new());
        for name in self.names() {
            match self.read(&name).and_then(|text| Ready::new(&name, &text)) {
                Ok(rules) => ready.push(rules),
                Err(error) => problems.push(error),
            }
        }
        (ready, problems)
    }

    /// Roda todas as regras salvas.
    pub fn scan_all(&self, analysis: &Analysis) -> (Vec<Value>, Vec<AppError>) {
        let (ready, mut problems) = self.ready();
        let mut hits = Vec::new();
        for rules in &ready {
            match scan(analysis, rules) {
                Ok(found) => hits.extend(found),
                Err(error) => problems.push(error),
            }
        }
        (hits, problems)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

// ---- Trechos -----------------------------------------------------------

/// Texto da amostra no formato que o YARA espera.
pub fn text_snippet(text: &Text) -> String {
    let wide = text.source == "UTF-16";
    let mut out = String::from("\"");
    let mut push = |byte: u8| match byte {
        b'"' => out.push_str("\\\""),
        b'\\' => out.push_str("\\\\"),
        b'\t' => out.push_str("\\t"),
        0x20..0x7f => out.push(char::from(byte)),
        _ => out.push_str(&format!("\\x{byte:02x}")),
    };
    let short: String = text.value.chars().take(120).collect();
    if wide {
        // Em UTF-16 as letras acentuadas ocupam um byte antes do zero.
        short.chars().filter_map(|c| u8::try_from(u32::from(c)).ok()).for_each(&mut push);
    } else {
        short.bytes().for_each(&mut push);
    }
    out.push('"');
    out + if wide { " wide" } else { " ascii" }
}

pub fn bytes_snippet(bytes: &[u8]) -> String {
    let text: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!("{{ {} }}", text.join(" "))
}

/// Instruções a partir de um endereço, com ?? no lugar do que muda entre compilações.
pub fn code_snippet(analysis: &Analysis, id: u64, at: &str, count: usize) -> Option<String> {
    let function = analysis.function(id)?;
    let lines: Vec<(String, String)> = if let Some(native) = &analysis.native {
        let start = parse_addr(at).unwrap_or(id).max(id);
        let offset = analysis.offset_of(start)? as usize;
        let room = (function.size.checked_sub(start - id)? as usize).min(count * 16);
        let bytes = analysis.bytes.get(offset..(offset + room).min(analysis.bytes.len()))?;
        code::pattern(bytes, start, native, |va| analysis.section_at(va).is_some_and(|s| s.va != 0), count)
    } else {
        let (d, m) = crate::android::dex::split_id(id);
        let from = at.strip_prefix(':').and_then(|t| u64::from_str_radix(t, 16).ok()).unwrap_or(0);
        analysis.dex.get(d)?.pattern(m, from, count)
    };
    if lines.is_empty() {
        return None;
    }
    let width = lines.iter().map(|(bytes, _)| bytes.len()).max().unwrap_or(0).min(36);
    let body: String = lines.iter().map(|(bytes, text)| format!("            {bytes:width$} // {text}\n")).collect();
    Some(format!("{{\n{body}        }}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erro_aponta_a_linha() {
        let text = "rule a {\n  strings:\n    $x = \"oi\"\n  condition:\n    $y\n}\n";
        let result = check(text);
        assert_eq!(result["problem"]["line"], 5, "{result}");
        assert_eq!(check("rule certa { condition: true }")["rules"][0], "certa");
    }

    #[test]
    fn nao_le_outros_arquivos_do_computador() {
        assert!(!check("include \"/etc/passwd\"\nrule a { condition: true }")["problem"].is_null());
    }

    #[test]
    fn nome_nao_sai_da_pasta() {
        let rules = Rules { dir: std::env::temp_dir().join("nada") };
        for bad in ["../x", "a/b", "", "a.b", "c:\\x"] {
            assert!(rules.path(bad).is_err(), "{bad}");
        }
        assert!(rules.path("Minhas regras-1").is_ok());
    }

    #[test]
    fn modulos_dos_modelos_existem() {
        let text = "import \"pe\"\nimport \"elf\"\nimport \"math\"\nimport \"hash\"\n\
            rule a { condition: pe.is_pe and pe.imports(\"kernel32.dll\", \"IsDebuggerPresent\") \
            and math.entropy(0, filesize) > 7 and elf.type == elf.ET_EXEC and hash.md5(0, 1) == \"\" }";
        assert!(check(text)["problem"].is_null(), "{}", check(text));
    }

    #[test]
    fn trechos_de_texto_sao_escapados() {
        let text = |value: &str, source: &str| Text {
            key: None,
            offset: None,
            value: value.into(),
            source: source.into(),
            category: "outro",
        };
        assert_eq!(text_snippet(&text(r#"C:\a "b""#, "ASCII")), r#""C:\\a \"b\"" ascii"#);
        assert_eq!(text_snippet(&text("ação", "ASCII")), r#""a\xc3\xa7\xc3\xa3o" ascii"#);
        assert_eq!(text_snippet(&text("ação", "UTF-16")), r#""a\xe7\xe3o" wide"#);
        let rule = format!("rule a {{ strings: $a = {} condition: $a }}", text_snippet(&text("ação\\", "UTF-16")));
        assert!(check(&rule)["problem"].is_null());
    }
}
