//! Extração de textos (ASCII, acentos em UTF-8 e UTF-16) e classificação por tipo.

use crate::model::Text;
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

pub const MAX_STRINGS: usize = 300_000;
const MAX_LENGTH: usize = 4096;

/// Ordem importa: a primeira categoria que casar vence.
static CATEGORIES: LazyLock<(Vec<&'static str>, RegexSet)> = LazyLock::new(|| {
    let rules = [
        ("url", r"(?i)\b(?:https?|ftp|wss?|tcp|mqtt)://[^\s/$.?#%{].[^\s]*"),
        ("email", r"(?i)\b[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,8}\b"),
        (
            "segredo",
            r"(?:^|[^0-9A-Za-z+/])AKIA[0-9A-Z]{16}(?:$|[^0-9A-Za-z+/])|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[0-9A-Za-z]{36}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[0-9A-Za-z-]{10,}",
        ),
        ("registro", r"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\|^(?:SOFTWARE|SYSTEM)\\[A-Za-z]|CurrentVersion\\Run"),
        (
            "caminho",
            r#"^[A-Za-z]:\\[^\x00-\x1f]+|^\\\\[\w.?-]+\\|%(?:APPDATA|TEMP|LOCALAPPDATA|PROGRAMDATA|USERPROFILE|SYSTEMROOT|WINDIR)%|^/(?:bin|data|dev|etc|home|lib|lib64|proc|root|sbin|sdcard|storage|sys|system|tmp|usr|var|opt)/[^\s]+|^\.{0,2}[\\/][\w .\\/-]+\.\w{1,5}$"#,
        ),
        (
            "comando",
            r"(?i)\b(?:cmd(?:\.exe)? /[ck]|powershell|rundll32|regsvr32|schtasks|mshta|wscript|cscript|bitsadmin|certutil|netsh|taskkill|/bin/(?:ba)?sh|chmod|wget |curl )",
        ),
        (
            "arquivo",
            r"(?i)^[\w .()-]{1,80}\.(?:exe|dll|sys|bat|cmd|ps1|vbs|js|json|xml|ini|cfg|conf|txt|log|dat|db|sqlite|zip|rar|7z|jar|apk|dex|so|py|php|html?|png|jpe?g|ico|pdb|key|pem)$",
        ),
        ("mensagem", r"^\S+(?: \S+){2,}"),
    ];
    let names = rules.iter().map(|(name, _)| *name).collect();
    (names, RegexSet::new(rules.iter().map(|(_, rule)| rule)).expect("regras de categoria válidas"))
});

static IP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\d.])((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?::\d{1,5})?(?:$|[^\d.])")
        .expect("regra de IP válida")
});
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|br|ru|cn|dev|app|xyz|top|info|biz|co|me|cc|tk|onion|gov|edu)(?::\d{1,5})?$")
        .expect("regra de domínio válida")
});

pub fn categorize(value: &str) -> &'static str {
    let (names, set) = &*CATEGORIES;
    let hit = set.matches(value).iter().next().map(|at| names[at]);
    // Texto de rede vale mais que "mensagem" ou "arquivo".
    match hit {
        Some(name) if !matches!(name, "mensagem" | "arquivo") => name,
        _ if is_ip(value) => "ip",
        _ if DOMAIN.is_match(value) => "dominio",
        other => other.unwrap_or("outro"),
    }
}

fn is_ip(value: &str) -> bool {
    // "1.0.0.0" e parecidos quase sempre são números de versão.
    IP.captures(value).is_some_and(|c| {
        let ip = &c[1];
        !(ip.starts_with("0.") || ip.ends_with(".0") || value.to_ascii_lowercase().contains("version"))
            && ip.split('.').any(|part| part.len() > 1)
    })
}

/// Varre um trecho do arquivo. `offset` é a posição do trecho no arquivo original.
pub fn scan(data: &[u8], offset: u64, min: usize, out: &mut Vec<Text>) {
    scan_narrow(data, offset, min, out);
    scan_wide(data, offset, min, out);
}

fn push(out: &mut Vec<Text>, offset: u64, value: String, source: &str) {
    if out.len() < MAX_STRINGS {
        out.push(Text { key: None, offset: Some(offset), category: categorize(&value), value, source: source.into() });
    }
}

fn printable(byte: u8) -> bool {
    (0x20..0x7f).contains(&byte) || byte == b'\t'
}

fn scan_narrow(data: &[u8], offset: u64, min: usize, out: &mut Vec<Text>) {
    let mut start = 0;
    let mut at = 0;
    let mut chars = 0;
    while at <= data.len() {
        let step = match data.get(at) {
            Some(&byte) if printable(byte) => 1,
            // Letras acentuadas do português em UTF-8 (U+00A0 a U+00FF).
            Some(0xc3) if data.get(at + 1).is_some_and(|b| (0x80..0xc0).contains(b)) => 2,
            Some(0xc2) if data.get(at + 1).is_some_and(|b| (0xa0..0xc0).contains(b)) => 2,
            _ => 0,
        };
        if step > 0 && at - start < MAX_LENGTH {
            at += step;
            chars += 1;
            continue;
        }
        if chars >= min {
            let value = String::from_utf8_lossy(&data[start..at]).into_owned();
            push(out, offset + start as u64, value, "ASCII");
        }
        if step == 0 {
            at += 1;
        }
        start = at;
        chars = 0;
    }
}

fn scan_wide(data: &[u8], offset: u64, min: usize, out: &mut Vec<Text>) {
    let mut at = 0;
    while at + 1 < data.len() {
        // "o\0" no fim de um texto comum não pode virar a primeira letra do texto UTF-16 seguinte.
        if at > 0 && data[at + 1] == 0 && (printable(data[at - 1]) || data[at - 1] >= 0x80) {
            at += 1;
            continue;
        }
        let mut end = at;
        while end + 1 < data.len()
            && data[end + 1] == 0
            && (printable(data[end]) || data[end] >= 0xa0)
            && end - at < MAX_LENGTH * 2
        {
            end += 2;
        }
        let length = (end - at) / 2;
        if length >= min {
            let value: String = data[at..end].iter().step_by(2).map(|&b| char::from(b)).collect();
            push(out, offset + at as u64, value, "UTF-16");
            at = end;
        } else {
            at += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(data: &[u8]) -> Vec<Text> {
        let mut out = Vec::new();
        scan(data, 0x100, 5, &mut out);
        out
    }

    #[test]
    fn encontra_ascii_acentos_e_utf16() {
        let mut data = b"\x00\x01ola mundo\x00".to_vec();
        data.extend("configuração\0".as_bytes());
        data.extend("janela".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend([0, 0]);
        let found = all(&data);
        let values: Vec<&str> = found.iter().map(|t| t.value.as_str()).collect();
        assert_eq!(values, ["ola mundo", "configuração", "janela"]);
        assert_eq!(found[0].offset, Some(0x102));
        assert_eq!(found[2].source, "UTF-16");
    }

    #[test]
    fn texto_no_fim_do_arquivo_nao_se_perde() {
        assert_eq!(all(b"final").len(), 1);
    }

    #[test]
    fn classifica_por_tipo() {
        for (value, category) in [
            ("https://exemplo.com/a", "url"),
            ("http://%s:%d/", "outro"),
            ("192.168.0.10", "ip"),
            ("version 1.2.3.4", "outro"),
            ("6.0.0.0", "outro"),
            ("api.exemplo.com.br", "dominio"),
            (r"Software\Microsoft\Windows\CurrentVersion\Run", "registro"),
            (r"C:\Windows\System32", "caminho"),
            ("cmd.exe /c del x", "comando"),
            ("kernel32.dll", "arquivo"),
            ("falha ao abrir arquivo", "mensagem"),
            ("fulano@exemplo.com", "email"),
        ] {
            assert_eq!(categorize(value), category, "{value}");
        }
    }
}
