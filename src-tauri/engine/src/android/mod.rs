//! APK, JAR e ZIP: manifesto, permissões, componentes, assinatura e conteúdo.

pub mod axml;
pub mod dex;
pub mod sign;

use crate::bytes::{find, hex, u32_at, u64_at};
use crate::error::{AppError, Result};
use crate::model::{Area, Fact, MapCell};
use crate::native::pe::certificate_names;
use axml::Element;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};

/// Trava contra "zip bombs": nenhum item é descompactado além disto.
const MAX_ENTRY: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub packed: u64,
    /// Muda quando o conteúdo muda; é o que a comparação usa.
    pub crc: u32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Permission {
    pub name: String,
    pub sensitive: bool,
    pub explain: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    pub kind: &'static str,
    pub name: String,
    pub exported: bool,
    pub permission: String,
    pub actions: Vec<String>,
    pub links: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    pub id: String,
    pub manifest: String,
    pub main_activity: String,
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub debuggable: bool,
    pub allow_backup: bool,
    pub cleartext: bool,
    pub permissions: Vec<Permission>,
    pub components: Vec<Component>,
    pub schemes: Vec<&'static str>,
    pub entries: Vec<Entry>,
}

pub type Archive<'a> = zip::ZipArchive<Cursor<&'a [u8]>>;

pub fn open(data: &[u8]) -> Result<Archive<'_>> {
    zip::ZipArchive::new(Cursor::new(data)).map_err(|error| {
        AppError::new("Abrir arquivo", "O arquivo ZIP/APK está corrompido ou usa um formato incomum")
            .detail(error)
            .hint("Alguns APKs são alterados de propósito para confundir ferramentas. Tente abrir com o Apktool.")
    })
}

pub fn read(archive: &mut Archive, name: &str) -> Result<Vec<u8>> {
    let fail =
        |detail: String| AppError::new("Ler pacote", format!("Não foi possível extrair \"{name}\"")).detail(detail);
    let entry = archive.by_name(name).map_err(|e| fail(e.to_string()))?;
    let mut out = Vec::new();
    entry.take(MAX_ENTRY + 1).read_to_end(&mut out).map_err(|e| fail(e.to_string()))?;
    if out.len() as u64 > MAX_ENTRY {
        return Err(fail("o conteúdo passa de 256 MB depois de descompactado".into()));
    }
    Ok(out)
}

/// Lista os itens e monta o mapa do arquivo com o que cada região guarda.
pub fn contents(archive: &mut Archive) -> (Vec<Entry>, Vec<MapCell>) {
    let mut entries = Vec::new();
    let mut map = Vec::new();
    for index in 0..archive.len() {
        let Ok(file) = archive.by_index_raw(index) else {
            continue;
        };
        if file.is_dir() {
            continue;
        }
        let name = file.name().map_or_else(|_| format!("item {index}"), |n| n.into_owned());
        let area = if name.ends_with(".dex") || name.ends_with(".so") || name.ends_with(".class") {
            Area::Code
        } else if name.starts_with("META-INF/") {
            Area::Import
        } else if name.starts_with("res/") || name.starts_with("assets/") || name.ends_with(".arsc") {
            Area::Resource
        } else {
            Area::Other
        };
        map.push(MapCell { offset: file.header_start(), entropy: 0.0, area, name: name.clone() });
        entries.push(Entry { name, size: file.size(), packed: file.compressed_size(), crc: file.crc32() });
    }
    map.sort_by_key(|cell| cell.offset);
    (entries, map)
}

pub fn dex_names(entries: &[Entry]) -> Vec<String> {
    let mut names: Vec<String> = entries
        .iter()
        .filter(|e| !e.name.contains('/') && e.name.starts_with("classes") && e.name.ends_with(".dex"))
        .map(|e| e.name.clone())
        .collect();
    names.sort_by_key(|name| (name.len(), name.clone()));
    names
}

pub fn package(data: &[u8], manifest: &[u8], entries: Vec<Entry>, facts: &mut Vec<Fact>) -> Option<Package> {
    let root = axml::parse(manifest)?;
    let number = |element: Option<&Element>, key: &str| {
        element.and_then(|e| e.attr(key)).and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    let sdk = root.child("uses-sdk");
    let app = root.child("application").cloned().unwrap_or_default();
    let flag = |key: &str, default: bool| app.attr(key).map_or(default, |v| v == "true" || v == "-1");
    let min_sdk = number(sdk, "minSdkVersion").max(1);
    let target_sdk = number(sdk, "targetSdkVersion").max(min_sdk);
    let id = root.attr("package").unwrap_or("").to_string();
    let components = components(&app, &id, target_sdk);
    let main_activity = components
        .iter()
        .find(|c| c.actions.iter().any(|a| a == "android.intent.action.MAIN") && c.kind == "Tela")
        .map(|c| c.name.clone())
        .unwrap_or_default();
    let mut permissions: Vec<Permission> = Vec::new();
    for element in root.children.iter().filter(|c| c.name.starts_with("uses-permission")) {
        let name = element.attr("name").unwrap_or("").to_string();
        if name.is_empty() || permissions.iter().any(|p| p.name == name) {
            continue;
        }
        let explain = sensitive_permission(name.rsplit('.').next().unwrap_or(""));
        permissions.push(Permission { sensitive: explain.is_some(), explain: explain.unwrap_or(""), name });
    }
    permissions.sort_by_key(|p| !p.sensitive);

    let (schemes, certificate) = signatures(data, &entries);
    facts.push(Fact::new("Pacote", id.clone()));
    facts.push(Fact::new(
        "Versão",
        format!("{} (código {})", root.attr("versionName").unwrap_or("?"), root.attr("versionCode").unwrap_or("?")),
    ));
    facts.push(Fact::new("Android mínimo", format!("API {min_sdk}{}", android_version(min_sdk))));
    facts.push(Fact::new("Android alvo", format!("API {target_sdk}{}", android_version(target_sdk))));
    if !main_activity.is_empty() {
        facts.push(Fact::new("Tela inicial", main_activity.clone()));
    }
    facts.push(Fact::new("Assinatura", if schemes.is_empty() { "Nenhuma".into() } else { schemes.join(", ") }));
    if let Some((fingerprint, names)) = certificate {
        facts.push(Fact {
            help: "Identifica quem assinou. Atualizações legítimas do mesmo app mantêm esta impressão.".into(),
            ..Fact::new("Certificado SHA-256", fingerprint)
        });
        if !names.is_empty() {
            facts.push(Fact::new("Nomes no certificado", names.join(", ")));
        }
    }

    Some(Package {
        manifest: root.to_xml(),
        main_activity,
        min_sdk,
        target_sdk,
        debuggable: flag("debuggable", false),
        allow_backup: flag("allowBackup", true),
        cleartext: flag("usesCleartextTraffic", target_sdk < 28),
        permissions,
        components,
        schemes,
        entries,
        id,
    })
}

fn components(app: &Element, package: &str, target_sdk: u32) -> Vec<Component> {
    let kinds = [
        ("activity", "Tela"),
        ("activity-alias", "Tela"),
        ("service", "Serviço"),
        ("receiver", "Receptor"),
        ("provider", "Provedor"),
    ];
    let mut out = Vec::new();
    for element in &app.children {
        let Some((_, kind)) = kinds.iter().find(|(tag, _)| *tag == element.name) else {
            continue;
        };
        let raw = element.attr("name").unwrap_or("");
        let name = match raw {
            _ if raw.starts_with('.') => format!("{package}{raw}"),
            _ if !raw.contains('.') => format!("{package}.{raw}"),
            _ => raw.to_string(),
        };
        let filters: Vec<&Element> = element.all("intent-filter").collect();
        let collect = |tag: &str, key: &str| -> Vec<String> {
            filters
                .iter()
                .flat_map(|f| f.all(tag).filter_map(|e| e.attr(key)).map(str::to_string).collect::<Vec<_>>())
                .collect()
        };
        let links = filters
            .iter()
            .flat_map(|f| f.children.iter().filter(|c| c.name == "data"))
            .filter_map(|d| {
                let scheme = d.attr("scheme")?;
                Some(format!("{scheme}://{}", d.attr("host").unwrap_or("")))
            })
            .collect();
        // Sem o atributo, o Android antigo exportava quem tinha intent-filter.
        let default = match *kind {
            "Provedor" => target_sdk < 17,
            _ => !filters.is_empty(),
        };
        out.push(Component {
            kind,
            name,
            exported: element.attr("exported").map_or(default, |v| v == "true"),
            permission: element.attr("permission").unwrap_or("").to_string(),
            actions: collect("action", "name"),
            links,
        });
    }
    out
}

fn android_version(api: u32) -> String {
    let name = match api {
        36 => "16",
        35 => "15",
        34 => "14",
        33 => "13",
        31 | 32 => "12",
        30 => "11",
        29 => "10",
        28 => "9",
        26 | 27 => "8",
        24 | 25 => "7",
        23 => "6",
        21 | 22 => "5",
        14..=20 => "4",
        _ => return String::new(),
    };
    format!(" (Android {name})")
}

fn sensitive_permission(name: &str) -> Option<&'static str> {
    Some(match name {
        "READ_SMS" | "RECEIVE_SMS" => "Ler mensagens SMS, inclusive códigos de verificação",
        "SEND_SMS" => "Enviar SMS, que pode gerar cobrança",
        "READ_CONTACTS" | "WRITE_CONTACTS" | "GET_ACCOUNTS" => "Acessar contatos e contas",
        "READ_CALL_LOG" | "WRITE_CALL_LOG" | "PROCESS_OUTGOING_CALLS" => "Acessar o histórico de chamadas",
        "CALL_PHONE" | "ANSWER_PHONE_CALLS" => "Fazer ou atender ligações",
        "READ_PHONE_STATE" | "READ_PHONE_NUMBERS" => "Identificar o aparelho e o número",
        "RECORD_AUDIO" => "Gravar áudio pelo microfone",
        "CAMERA" => "Usar a câmera",
        "ACCESS_FINE_LOCATION" | "ACCESS_COARSE_LOCATION" => "Obter a localização",
        "ACCESS_BACKGROUND_LOCATION" => "Obter a localização com o app fechado",
        "READ_EXTERNAL_STORAGE" | "WRITE_EXTERNAL_STORAGE" => "Acessar arquivos do aparelho",
        "MANAGE_EXTERNAL_STORAGE" => "Acessar todos os arquivos do aparelho",
        "READ_MEDIA_IMAGES" | "READ_MEDIA_VIDEO" | "READ_MEDIA_AUDIO" => "Acessar fotos, vídeos ou áudios",
        "SYSTEM_ALERT_WINDOW" => "Desenhar por cima de outros apps, técnica usada em golpes de tela falsa",
        "BIND_ACCESSIBILITY_SERVICE" => "Controlar e ler a tela por acessibilidade",
        "BIND_DEVICE_ADMIN" => "Administrar o aparelho",
        "REQUEST_INSTALL_PACKAGES" => "Pedir a instalação de outros apps",
        "QUERY_ALL_PACKAGES" => "Listar todos os apps instalados",
        "BODY_SENSORS" => "Ler sensores corporais",
        "READ_CALENDAR" | "WRITE_CALENDAR" => "Acessar a agenda",
        "BIND_NOTIFICATION_LISTENER_SERVICE" => "Ler todas as notificações",
        "PACKAGE_USAGE_STATS" => "Ver quais apps são usados",
        _ => return None,
    })
}

type Certificate = (String, Vec<String>);

/// Esquemas de assinatura presentes. Não valida a assinatura, só identifica.
fn signatures(data: &[u8], entries: &[Entry]) -> (Vec<&'static str>, Option<Certificate>) {
    let mut schemes = Vec::new();
    let mut certificate = None;
    let v1 = entries
        .iter()
        .find(|e| e.name.starts_with("META-INF/") && [".RSA", ".DSA", ".EC"].iter().any(|ext| e.name.ends_with(ext)));
    if let Some(entry) = v1 {
        schemes.push("v1 (JAR)");
        if let Some(block) = open(data).ok().and_then(|mut a| read(&mut a, &entry.name).ok()) {
            certificate = embedded_certificate(&block);
        }
    }
    let magic = b"APK Sig Block 42";
    let tail = data.len().saturating_sub(64 * 1024 * 1024);
    if let Some(end) = find(data, magic, tail) {
        let size = u64_at(data, end - 8).unwrap_or(0) as usize;
        let mut at = (end + 16).saturating_sub(size);
        while at + 12 <= end - 8 {
            let (Some(length), Some(id)) = (u64_at(data, at), u32_at(data, at + 8)) else {
                break;
            };
            let name = match id {
                0x7109_871a => "v2",
                0xf053_68c0 => "v3",
                0x1b93_ad61 => "v3.1",
                _ => "",
            };
            if !name.is_empty() {
                schemes.push(name);
                let stop = at.saturating_add(8).saturating_add(length as usize).min(data.len());
                certificate = embedded_certificate(&data[at..stop]).or(certificate);
            }
            let Some(next) = at.checked_add(8).and_then(|a| a.checked_add(length as usize)) else {
                break;
            };
            at = next;
        }
    }
    (schemes, certificate)
}

/// Primeiro certificado X.509 do bloco: SEQUENCE que começa com outra SEQUENCE e a versão v3.
fn embedded_certificate(block: &[u8]) -> Option<Certificate> {
    (0..block.len().saturating_sub(16)).find_map(|at| {
        let head = &block[at..];
        if !(head[0] == 0x30 && head[1] == 0x82 && head[4] == 0x30 && head[5] == 0x82) {
            return None;
        }
        if head[8..13] != [0xa0, 0x03, 0x02, 0x01, 0x02] {
            return None;
        }
        let length = usize::from(head[2]) << 8 | usize::from(head[3]);
        let der = head.get(..length + 4)?;
        Some((hex(&Sha256::digest(der)), certificate_names(der, 0, der.len())))
    })
}
