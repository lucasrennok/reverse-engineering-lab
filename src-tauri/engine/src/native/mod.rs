//! Leitura de executáveis nativos. `pe` e `elf` entregam a mesma `Image`;
//! `code` descobre funções e referências a partir dela.

pub mod code;
pub mod elf;
pub mod pe;

use crate::model::{Export, Fact, Import, Native, Section};

pub struct Symbol {
    pub va: u64,
    pub name: String,
    pub size: u64,
}

pub struct Start {
    pub va: u64,
    pub size: u64,
    pub origin: &'static str,
}

#[derive(Default)]
pub struct Image {
    pub native: Native,
    pub dotnet: bool,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub symbols: Vec<Symbol>,
    pub starts: Vec<Start>,
    pub facts: Vec<Fact>,
    pub protections: Vec<Fact>,
    pub warnings: Vec<String>,
}

impl Image {
    pub fn offset_of(&self, va: u64) -> Option<usize> {
        let section = self.sections.iter().find(|s| s.contains(va))?;
        let delta = va - section.va;
        (delta < section.size).then_some((section.offset + delta) as usize)
    }
}

/// Traduz nomes "decorados" de C++, Rust e MSVC.
pub fn demangle(name: &str) -> String {
    if let Ok(rust) = rustc_demangle::try_demangle(name) {
        return format!("{rust:#}");
    }
    if name.starts_with("_Z") {
        if let Some(text) = cpp_demangle::Symbol::new(name).ok().and_then(|symbol| symbol.demangle().ok()) {
            return text;
        }
    }
    if name.starts_with('?') {
        if let Ok(text) = msvc_demangler::demangle(name, msvc_demangler::DemangleFlags::NAME_ONLY) {
            return text;
        }
    }
    name.to_string()
}

/// Data UTC a partir de segundos Unix, sem depender de biblioteca de calendário.
pub fn date(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m) = (seconds / 3600 % 24, seconds / 60 % 60);
    format!("{day:02}/{month:02}/{year} {h:02}:{m:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converte_datas() {
        assert_eq!(date(0), "01/01/1970 00:00 UTC");
        assert_eq!(date(1_709_210_096), "29/02/2024 12:34 UTC");
    }

    #[test]
    fn traduz_nomes_decorados() {
        assert_eq!(demangle("_ZN3foo3barEv"), "foo::bar()");
        assert_eq!(demangle("main"), "main");
        assert!(demangle("?run@App@@QEAAXXZ").contains("App::run"));
    }
}
