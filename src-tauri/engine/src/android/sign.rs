//! Alinha e assina um APK remontado para ele instalar em um aparelho de teste.
//!
//! Usa o esquema v2 (Android 7 ou mais novo) com uma chave ECDSA P-256 criada no próprio
//! computador. Ela só serve para testes: não é a chave do autor do app, e o Android sabe disso.

use crate::error::{AppError, Result};

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const AREA: &str = "Assinar APK";
const CHUNK: usize = 1024 * 1024;
const V2_ID: u32 = 0x7109_871a;
/// ECDSA com SHA-256, na lista de algoritmos do Android.
const ALGORITHM: u32 = 0x0201;
const MAGIC: &[u8] = b"APK Sig Block 42";
/// Bibliotecas nativas precisam começar em uma página; 16 KB atende aparelhos novos e antigos.
const LIBRARY_ALIGNMENT: u16 = 16_384;

fn fail(message: &str, detail: impl ToString) -> AppError {
    AppError::new(AREA, message).detail(detail)
}

/// A mesma chave é usada sempre, para uma nova versão instalar por cima da anterior.
pub fn key(path: &Path) -> Result<SigningKey> {
    if let Ok(saved) = fs::read(path) {
        return SigningKey::from_slice(&saved).map_err(|e| {
            fail("A chave de teste está danificada", e)
                .hint("Apague o arquivo chave-de-teste.key na pasta de dados do app e tente de novo.")
        });
    }
    loop {
        let mut secret = [0_u8; 32];
        getrandom::fill(&mut secret).map_err(|e| fail("O sistema não gerou números aleatórios", e))?;
        // Um número fora do intervalo da curva é raríssimo; nesse caso, sorteia de novo.
        if let Ok(key) = SigningKey::from_slice(&secret) {
            fs::write(path, secret).map_err(|e| fail("Não foi possível guardar a chave de teste", e))?;
            return Ok(key);
        }
    }
}

pub fn sign(input: &Path, output: &Path, key: &SigningKey) -> Result<()> {
    let data = fs::read(input).map_err(|e| fail("Não foi possível ler o APK remontado", e))?;
    let aligned = align(&data)?;
    let signed = add_signature(&aligned, key)?;
    fs::write(output, signed).map_err(|e| fail("Não foi possível gravar o APK assinado", e))
}

/// Regrava o ZIP sem a assinatura antiga e com os itens não compactados nas posições que o Android exige.
fn align(data: &[u8]) -> Result<Vec<u8>> {
    let problem = |e: zip::result::ZipError| fail("O APK remontado não pôde ser reorganizado", e);
    let mut archive = ZipArchive::new(Cursor::new(data)).map_err(problem)?;
    let mut writer = ZipWriter::new(Cursor::new(Vec::with_capacity(data.len())));
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).map_err(problem)?;
        let name = file.name().map_err(problem)?.into_owned();
        if file.is_dir() || is_old_signature(&name) {
            continue;
        }
        // A partir do Android 11 a tabela de recursos não pode estar compactada.
        let store = file.compression() == CompressionMethod::Stored || name == "resources.arsc";
        if !store {
            writer.raw_copy_file(file).map_err(problem)?;
            continue;
        }
        let alignment = if name.ends_with(".so") { LIBRARY_ALIGNMENT } else { 4 };
        let options =
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored).with_alignment(alignment);
        writer.start_file(name, options).map_err(problem)?;
        let mut content = Vec::new();
        file.read_to_end(&mut content).map_err(|e| fail("Um item do APK está corrompido", e))?;
        writer.write_all(&content).map_err(|e| fail("Não foi possível montar o APK", e))?;
    }
    Ok(writer.finish().map_err(problem)?.into_inner())
}

fn is_old_signature(name: &str) -> bool {
    name.strip_prefix("META-INF/").is_some_and(|rest| {
        rest == "MANIFEST.MF" || [".SF", ".RSA", ".DSA", ".EC"].iter().any(|ext| rest.ends_with(ext))
    })
}

fn add_signature(apk: &[u8], key: &SigningKey) -> Result<Vec<u8>> {
    let end = apk.len().checked_sub(22).filter(|&at| apk[at..].starts_with(b"PK\x05\x06"));
    let end = end.ok_or_else(|| fail("O APK remontado tem um final inesperado", "fim do ZIP não encontrado"))?;
    let central = crate::bytes::u32_at(apk, end + 16).unwrap_or(u32::MAX) as usize;
    if central > end {
        return Err(fail("O APK remontado tem um índice inválido", central));
    }
    // O bloco entra antes do índice; o resumo é calculado como se ele não existisse.
    let digest = content_digest(&[&apk[..central], &apk[central..end], &apk[end..]]);
    let block = signing_block(&digest, key);
    let mut out = Vec::with_capacity(apk.len() + block.len());
    out.extend(&apk[..central]);
    out.extend(&block);
    out.extend(&apk[central..end]);
    let mut tail = apk[end..].to_vec();
    let moved = u32::try_from(central + block.len()).map_err(|e| fail("O APK passa de 4 GB", e))?;
    tail[16..20].copy_from_slice(&moved.to_le_bytes());
    out.extend(tail);
    Ok(out)
}

/// Resumo em pedaços de 1 MB, como define o esquema v2.
fn content_digest(parts: &[&[u8]]) -> [u8; 32] {
    let digests: Vec<[u8; 32]> = parts
        .iter()
        .flat_map(|part| part.chunks(CHUNK))
        .map(|chunk| {
            let mut hasher = Sha256::new();
            hasher.update([0xa5]);
            hasher.update((chunk.len() as u32).to_le_bytes());
            hasher.update(chunk);
            hasher.finalize().into()
        })
        .collect();
    let mut hasher = Sha256::new();
    hasher.update([0x5a]);
    hasher.update((digests.len() as u32).to_le_bytes());
    for digest in digests {
        hasher.update(digest);
    }
    hasher.finalize().into()
}

/// Bloco com o tamanho na frente (32 bits), formato usado em toda a assinatura v2.
fn sized(content: &[u8]) -> Vec<u8> {
    [&(content.len() as u32).to_le_bytes(), content].concat()
}

fn signing_block(digest: &[u8], key: &SigningKey) -> Vec<u8> {
    let tagged = |value: &[u8]| sized(&sized(&[&ALGORITHM.to_le_bytes()[..], &sized(value)].concat()));
    let certificate = certificate(key);
    let signed = [tagged(digest), sized(&sized(&certificate)), sized(&[])].concat();
    let signature: Signature = key.sign(&signed);
    let signer = [sized(&signed), tagged(signature.to_der().as_bytes()), sized(&public_key(key))].concat();
    let value = sized(&sized(&signer));

    let pair = [&(value.len() as u64 + 4).to_le_bytes()[..], &V2_ID.to_le_bytes(), &value].concat();
    let size = (pair.len() as u64 + 24).to_le_bytes();
    [&size[..], &pair, &size, MAGIC].concat()
}

// ---- Certificado X.509 mínimo, em DER ----------------------------------

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut out = vec![tag];
    match length {
        0..=127 => out.push(length as u8),
        128..=255 => out.extend([0x81, length as u8]),
        _ => out.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    out.extend(content);
    out
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

/// Chave pública no formato SubjectPublicKeyInfo.
fn public_key(key: &SigningKey) -> Vec<u8> {
    let ec = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let p256 = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let point = key.verifying_key().to_sec1_point(false);
    sequence(&[&sequence(&[&ec, &p256]), &der(0x03, &[&[0], point.as_bytes()].concat())])
}

fn certificate(key: &SigningKey) -> Vec<u8> {
    let algorithm = sequence(&[&der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let common_name =
        sequence(&[&der(0x06, &[0x55, 0x04, 0x03]), &der(0x0c, "Sentinel Lab - chave de teste".as_bytes())]);
    let name = sequence(&[&der(0x31, &common_name)]);
    // Datas fixas mantêm o certificado idêntico entre assinaturas; o Android não confere a validade.
    let validity = sequence(&[&der(0x17, b"250101000000Z"), &der(0x18, b"20750101000000Z")]);
    let public = public_key(key);
    let mut serial: [u8; 8] = Sha256::digest(&public)[..8].try_into().unwrap_or([1; 8]);
    serial[0] = serial[0] & 0x7f | 1;
    let version = der(0xa0, &der(0x02, &[2]));
    let body = sequence(&[&version, &der(0x02, &serial), &algorithm, &name, &validity, &name, &public]);
    let signature: Signature = key.sign(&body);
    let signature = der(0x03, &[&[0], signature.to_der().as_bytes()].concat());
    sequence(&[&body, &algorithm, &signature])
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    fn sample() -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let packed = SimpleFileOptions::default();
        let stored = packed.compression_method(CompressionMethod::Stored);
        for (name, size, options) in [
            ("AndroidManifest.xml", 3000, packed),
            ("META-INF/CERT.RSA", 100, packed),
            ("META-INF/services/x", 10, packed),
            ("lib/arm64-v8a/libx.so", 5001, stored),
            ("resources.arsc", 2_100_003, packed),
        ] {
            writer.start_file(name, options).unwrap();
            writer.write_all(&(0..size).map(|i| (i * 7 % 251) as u8).collect::<Vec<_>>()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn alinha_e_tira_so_a_assinatura_antiga() {
        let aligned = align(&sample()).unwrap();
        let mut archive = ZipArchive::new(Cursor::new(&aligned)).unwrap();
        let names: Vec<String> = archive.file_names().map(|n| n.unwrap().to_string()).collect();
        assert!(!names.iter().any(|n| n == "META-INF/CERT.RSA"));
        assert!(names.iter().any(|n| n == "META-INF/services/x"));
        let library = archive.by_name("lib/arm64-v8a/libx.so").unwrap().data_start().unwrap();
        assert_eq!(library % u64::from(LIBRARY_ALIGNMENT), 0);
        let resources = archive.by_name("resources.arsc").unwrap();
        assert_eq!(resources.compression(), CompressionMethod::Stored);
        assert_eq!(resources.data_start().unwrap() % 4, 0);
    }

    #[test]
    fn apk_assinado_continua_abrindo_e_a_assinatura_confere() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let aligned = align(&sample()).unwrap();
        let signed = add_signature(&aligned, &key).unwrap();
        let mut archive = ZipArchive::new(Cursor::new(&signed)).unwrap();
        let mut content = Vec::new();
        archive.by_name("resources.arsc").unwrap().read_to_end(&mut content).unwrap();
        assert_eq!(content.len(), 2_100_003);

        // Lê um elemento DER: devolve (elemento inteiro, conteúdo, resto).
        fn element(data: &[u8]) -> (&[u8], &[u8], &[u8]) {
            let (header, length) = match data[1] {
                0x81 => (3, usize::from(data[2])),
                0x82 => (4, usize::from(data[2]) << 8 | usize::from(data[3])),
                short => (2, usize::from(short)),
            };
            (&data[..header + length], &data[header..header + length], &data[header + length..])
        }
        let certificate = certificate(&key);
        let (body, _, rest) = element(element(&certificate).1);
        let (_, _, rest) = element(rest);
        let signature = Signature::from_der(&element(rest).1[1..]).unwrap();
        assert!(key.verifying_key().verify(body, &signature).is_ok());
    }

    #[test]
    fn a_chave_e_criada_uma_vez_e_reaproveitada() {
        let path = std::env::temp_dir().join(format!("sentinel-chave-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let first = key(&path).unwrap();
        assert_eq!(first.verifying_key(), key(&path).unwrap().verifying_key());
        fs::remove_file(path).unwrap();
    }
}
