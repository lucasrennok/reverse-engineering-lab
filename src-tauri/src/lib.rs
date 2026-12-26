use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Cursor, Read};
use std::path::Path;

const MAX_SIZE: u64 = 64 * 1024 * 1024;
const READ_BUFFER_SIZE: usize = 64 * 1024;
const MAX_STRINGS: usize = 200;
const MAX_STRING_LENGTH: usize = 4096;

#[derive(Debug, Serialize)]
struct Report {
    name: String,
    kind: String,
    size: u64,
    sha256: String,
    findings: Vec<String>,
    strings: Vec<String>,
    arch: String,
}

#[tauri::command]
fn analyze_file(name: String, bytes: Vec<u8>) -> Result<Report, String> {
    analyze_reader(&name, Cursor::new(bytes.as_slice()), bytes.len() as u64)
}

#[tauri::command]
fn analyze_path(path: String) -> Result<Report, String> {
    let file_path = Path::new(&path);
    if !file_path.is_absolute() {
        return Err("O caminho de análise deve ser absoluto".into());
    }
    let file = File::open(file_path)
        .map_err(|error| format!("Não foi possível abrir o arquivo: {error}"))?;
    let size = file.metadata().map_err(|error| error.to_string())?.len();
    let name = file_path
        .file_name()
        .and_then(|part| part.to_str())
        .ok_or("Nome de arquivo inválido")?;
    analyze_reader(name, BufReader::with_capacity(READ_BUFFER_SIZE, file), size)
}

fn analyze_reader(name: &str, mut reader: impl Read, size: u64) -> Result<Report, String> {
    if size > MAX_SIZE {
        return Err("Arquivo excede o limite inicial de 64 MiB".into());
    }

    let mut hasher = Sha256::new();
    let mut buffer = [0; READ_BUFFER_SIZE];
    let mut header = [0; 20];
    let mut header_len = 0;
    let mut processed = 0_u64;
    let mut current = Vec::with_capacity(128);
    let mut strings = Vec::with_capacity(MAX_STRINGS.min(64));

    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|error| format!("Falha ao ler amostra: {error}"))?;
        if count == 0 {
            break;
        }
        processed += count as u64;
        if processed > MAX_SIZE {
            return Err("Arquivo excedeu o limite de 64 MiB durante a leitura".into());
        }
        let chunk = &buffer[..count];
        hasher.update(chunk);
        let header_count = (header.len() - header_len).min(count);
        header[header_len..header_len + header_count].copy_from_slice(&chunk[..header_count]);
        header_len += header_count;

        for &byte in chunk {
            if (32..=126).contains(&byte) {
                if current.len() < MAX_STRING_LENGTH {
                    current.push(byte);
                }
            } else {
                save_string(&mut strings, &current);
                current.clear();
            }
        }
    }
    save_string(&mut strings, &current);

    let lower_name = name.to_ascii_lowercase();
    let kind = if lower_name.ends_with(".apk") && header.starts_with(b"PK\x03\x04") {
        "APK"
    } else if header.starts_with(b"MZ") {
        "PE/EXE"
    } else if header.starts_with(b"\x7fELF") {
        "ELF"
    } else {
        return Err("Formato não suportado (APK, EXE/PE e ELF)".into());
    };

    let arch = if kind == "ELF" && header_len >= 20 {
        let machine = if header[5] == 2 {
            u16::from_be_bytes([header[18], header[19]])
        } else {
            u16::from_le_bytes([header[18], header[19]])
        };
        match machine {
            3 => "x86",
            40 => "ARM",
            62 => "x86_64",
            183 => "AArch64",
            _ => "ELF (arquitetura não identificada)",
        }
        .to_string()
    } else if kind == "PE/EXE" && header_len > 0x40 {
        "PE (arquitetura será identificada na próxima versão)".into()
    } else {
        "Não identificada".into()
    };

    let mut findings = vec![
        "SHA-256 calculado localmente".into(),
        format!(
            "{} strings ASCII imprimíveis extraídas (limite 200)",
            strings.len()
        ),
        "Nenhum veredito de malware é inferido sem regras/assinaturas configuradas".into(),
    ];
    if kind == "APK" {
        findings.push(
            "Contêiner APK reconhecido; análise de Manifest/ZIP ficará para próxima etapa".into(),
        );
    }

    Ok(Report {
        name: name.into(),
        kind: kind.into(),
        size: processed,
        sha256: format!("{:x}", hasher.finalize()),
        findings,
        strings,
        arch,
    })
}

fn save_string(strings: &mut Vec<String>, current: &[u8]) {
    if current.len() >= 6 && strings.len() < MAX_STRINGS {
        strings.push(String::from_utf8_lossy(current).into_owned());
    }
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![analyze_file, analyze_path])
        .run(tauri::generate_context!())
        .expect("erro ao iniciar Sentinel Lab");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_strings_are_deterministic() {
        let report = analyze_file("x.exe".into(), b"MZhello printable marker\0".to_vec()).unwrap();
        assert_eq!(report.sha256.len(), 64);
        assert!(report
            .strings
            .iter()
            .any(|value| value.contains("printable marker")));
    }

    #[test]
    fn rejects_unknown_format() {
        assert!(analyze_file("x.bin".into(), vec![1, 2, 3]).is_err());
    }

    #[test]
    fn rejects_extension_only_file_spoofing() {
        assert!(analyze_file("pretend.apk".into(), b"not an APK".to_vec()).is_err());
    }

    #[test]
    fn recognizes_zip_based_apk_container() {
        let report = analyze_file("package.apk".into(), b"PK\x03\x04payload".to_vec()).unwrap();
        assert_eq!(report.kind, "APK");
    }

    #[test]
    fn analyzes_a_local_path_without_json_byte_transfer() {
        let path =
            std::env::temp_dir().join(format!("sentinel-lab-{}-sample.exe", std::process::id()));
        std::fs::write(&path, b"MZlocal file marker").unwrap();
        let report = analyze_path(path.to_string_lossy().into_owned()).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(report.kind, "PE/EXE");
        assert!(report
            .strings
            .iter()
            .any(|value| value.contains("local file marker")));
    }

    #[test]
    fn rejects_relative_paths() {
        assert!(analyze_path("sample.exe".into()).is_err());
    }

    #[test]
    fn bounds_the_number_and_length_of_strings() {
        let mut bytes = b"MZ".to_vec();
        bytes.extend(std::iter::repeat_n(b'A', MAX_STRING_LENGTH + 1));
        let report = analyze_file("x.exe".into(), bytes).unwrap();
        assert_eq!(report.strings.len(), 1);
        assert_eq!(report.strings[0].len(), MAX_STRING_LENGTH);
    }

    #[test]
    fn recognizes_elf_machine_endianness() {
        let mut bytes = vec![0; 20];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[5] = 2;
        bytes[18..20].copy_from_slice(&183u16.to_be_bytes());
        let report = analyze_file("app.elf".into(), bytes).unwrap();
        assert_eq!(report.arch, "AArch64");
    }

    #[test]
    fn rejects_large_files_before_hashing() {
        let bytes = vec![0; MAX_SIZE as usize + 1];
        assert!(analyze_file("x.exe".into(), bytes)
            .unwrap_err()
            .contains("64 MiB"));
    }
}
