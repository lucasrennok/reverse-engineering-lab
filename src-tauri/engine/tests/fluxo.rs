//! Fluxos completos pelo mesmo ponto de entrada da interface. A amostra nativa é o próprio
//! executável de teste: um PE no Windows e um ELF no Linux, sem binários no repositório.

use sentinel_engine::Engine;
use serde_json::{json, Value};
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MARK: &str = "marca-unica-do-teste-de-fluxo";

struct Lab {
    engine: Arc<Engine>,
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sentinel-fluxo-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self { engine: Engine::new(dir.join("dados")), dir }
    }

    fn call(&self, command: &str, args: Value) -> Value {
        self.engine.call(command, args).unwrap_or_else(|error| panic!("{command}: {error}"))
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, data).unwrap();
        path
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn open(lab: &Lab, path: &Path) -> Value {
    lab.call("open", json!({ "path": path }))
}

#[test]
fn do_texto_ate_a_funcao_e_de_volta() {
    black_box(MARK.as_ptr());
    let lab = Lab::new("nativo");
    let sample = open(&lab, &std::env::current_exe().unwrap());
    assert!(matches!(sample["kind"].as_str(), Some("pe" | "elf")));
    assert!(sample["counts"]["functions"].as_u64().unwrap() > 100);
    assert!(sample["map"].as_array().unwrap().len() > 100);

    let found = lab.call("strings", json!({ "query": MARK }));
    let text = &found["items"][0];
    assert!(text["uses"].as_u64().unwrap() > 0, "o texto precisa ter referências: {text}");
    let detail = lab.call("string", json!({ "index": text["index"] }));
    // O compilador cola textos vizinhos, então nem todo usuário do trecho usa a marca.
    let users = detail["users"].as_array().unwrap();
    let reached = users.iter().any(|user| {
        let function = lab.call("function", json!({ "id": user["id"] }));
        let lines = function["lines"].as_array().unwrap();
        assert!(lines.iter().any(|l| l["at"] == user["at"]), "a referência aponta para uma instrução listada");
        function["strings"].as_array().unwrap().iter().any(|s| s["label"].as_str().unwrap().contains(MARK))
    });
    assert!(reached, "alguma função precisa mostrar o texto");

    let hits = lab.call("search", json!({ "query": MARK }));
    assert!(hits.as_array().unwrap().iter().any(|h| h["group"] == "Textos"));
}

#[test]
fn trabalho_da_pessoa_fica_salvo_e_o_original_nao_muda() {
    let lab = Lab::new("trabalho");
    let original = fs::read(std::env::current_exe().unwrap()).unwrap();
    let path = lab.write("programa.bin", &original);
    let sample = open(&lab, &path);
    let id = sample["entry"].as_str().unwrap().to_string();
    lab.call("rename", json!({ "id": id, "text": "comeco" }));
    lab.call("comment", json!({ "id": id, "text": "ponto de partida" }));
    lab.call("notes", json!({ "text": "minhas notas" }));
    lab.call("patchBytes", json!({ "offset": 0, "hex": "00 01" }));
    assert_eq!(lab.call("hex", json!({ "offset": 0, "len": 2 }))["hex"], "0001");

    let blocked = lab.engine.call("exportPatched", json!({ "path": path }));
    assert!(blocked.is_err(), "não pode gravar por cima do original");
    let copy = lab.dir.join("copia.bin");
    lab.call("exportPatched", json!({ "path": copy }));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(&fs::read(&copy).unwrap()[..2], &[0, 1]);

    // Um motor novo na mesma pasta é o app reaberto.
    let again = Engine::new(lab.dir.join("dados"));
    let sample = again.call("open", json!({ "path": path })).unwrap();
    assert_eq!(sample["notes"], "minhas notas");
    assert_eq!(sample["patches"], 2);
    assert_eq!(again.call("function", json!({ "id": id })).unwrap()["name"], "comeco");
    let report = again.call("report", json!({ "format": "html" })).unwrap();
    for piece in ["comeco", "ponto de partida", "minhas notas"] {
        assert!(report.as_str().unwrap().contains(piece), "{piece}");
    }
    again.call("undoPatches", json!({})).unwrap();
    assert_eq!(again.call("summary", json!({})).unwrap()["patches"], 0);
}

#[test]
fn saida_do_ghidra_aparece_na_funcao_com_os_nomes_do_app() {
    let lab = Lab::new("pseudo");
    let path = lab.write("programa.bin", &fs::read(std::env::current_exe().unwrap()).unwrap());
    let sample = open(&lab, &path);
    let entry = sample["entry"].as_str().unwrap().to_string();
    let base = sample["facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["label"] == "Endereço base")
        .map_or(0, |f| u64::from_str_radix(&f["value"].as_str().unwrap()[2..], 16).unwrap());
    let offset = u64::from_str_radix(&entry[2..], 16).unwrap() - base;
    let dir = lab.dir.join("dados/samples").join(sample["sha256"].as_str().unwrap()).join("ghidra");
    fs::create_dir_all(&dir).unwrap();
    let name = format!("FUN_{:08x}", 0x10_0000 + offset);
    let line = json!({ "offset": offset, "base": 0x10_0000, "name": name, "code": format!("void {name}(void) {{}}") });
    fs::write(dir.join("funcoes.jsonl"), format!("{line}\n{{\"incompleta")).unwrap();

    open(&lab, &path);
    lab.call("rename", json!({ "id": entry, "text": "comeco" }));
    let pseudo = &lab.call("function", json!({ "id": entry }))["pseudo"];
    assert_eq!(pseudo["code"], "void comeco(void) {}");
}

#[test]
fn arquivos_quebrados_viram_analise_em_bytes_ou_erro_explicado() {
    let lab = Lab::new("quebrados");
    let program = fs::read(std::env::current_exe().unwrap()).unwrap();
    for size in [2, 64, 200, 1000, 5000] {
        let path = lab.write("cortado.exe", &program[..size]);
        open(&lab, &path);
        lab.call("strings", json!({}));
        lab.call("functions", json!({}));
        lab.call("report", json!({ "format": "md" }));
    }
    let path = lab.write("falso.apk", b"PK\x03\x04 isto nao e um zip");
    let error = lab.engine.call("open", json!({ "path": path })).unwrap_err();
    assert!(!error.hint.is_empty());
    assert!(lab.engine.call("open", json!({ "path": lab.dir.join("nada") })).is_err());
    let events = lab.call("events", json!({}));
    assert!(events.as_array().unwrap().iter().any(|e| e["level"] == "erro"), "erros ficam registrados");
    lab.call("clearEvents", json!({}));
    assert!(lab.call("events", json!({})).as_array().unwrap().is_empty());
}

#[test]
fn busca_bytes_por_hexadecimal_e_por_texto() {
    let lab = Lab::new("bytes");
    let mut data = vec![0_u8; 100];
    data[40..45].copy_from_slice(b"senha");
    data.extend("chave".encode_utf16().flat_map(u16::to_le_bytes));
    let path = lab.write("dados.bin", &data);
    open(&lab, &path);
    let at = |query: &str, from: u64| lab.call("findBytes", json!({ "query": query, "from": from }));
    assert_eq!(at("73 65 6e", 0)["offset"], 40);
    assert_eq!(at("\"chave\"", 0)["offset"], 100);
    let again = at("\"senha\"", 41);
    assert_eq!((&again["offset"], &again["wrapped"]), (&json!(40), &json!(true)));
    assert!(at("ff ff", 0).is_null());
}

#[test]
fn configuracoes_sao_salvas() {
    let lab = Lab::new("config");
    let mut settings = lab.call("start", json!({}))["settings"].clone();
    settings["theme"] = json!("light");
    settings["minString"] = json!(8);
    lab.call("saveSettings", settings);
    let again = Engine::new(lab.dir.join("dados")).call("start", json!({})).unwrap();
    assert_eq!(again["settings"]["theme"], "light");
    assert_eq!(again["settings"]["minString"], 8);
}
