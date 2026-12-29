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

#[test]
fn regra_yara_do_trecho_ate_o_resultado() {
    black_box(MARK.as_ptr());
    let lab = Lab::new("yara");
    let sample = open(&lab, &std::env::current_exe().unwrap());
    let found = lab.call("strings", json!({ "query": MARK }));
    let text = lab.call("snippet", json!({ "kind": "texto", "index": found["items"][0]["index"] }));
    let code = lab.call("snippet", json!({ "kind": "codigo", "id": sample["entry"], "len": 8 }));
    assert!(code["text"].as_str().unwrap().contains("//"), "o trecho explica cada instrução: {code}");
    let rule = format!(
        "rule teste : estudo {{\n  meta:\n    descricao = \"exemplo\"\n  strings:\n    $t = {}\n    $c = {}\n  condition:\n    all of them\n}}\n",
        text["text"].as_str().unwrap(),
        code["text"].as_str().unwrap()
    );
    assert!(lab.call("checkRule", json!({ "text": rule }))["problem"].is_null(), "{rule}");
    let hits = lab.call("testRule", json!({ "text": rule }));
    assert_eq!(hits[0]["rule"], "teste");
    assert_eq!(hits[0]["meta"][0], json!(["descricao", "exemplo"]));

    lab.call("saveRule", json!({ "name": "minha", "text": rule, "on": true }));
    assert!(lab.engine.call("saveRule", json!({ "name": "minha", "text": "", "on": true })).is_err());
    assert_eq!(lab.call("summary", json!({}))["yara"][0]["rule"], "teste");
    // Um arquivo quebrado não impede os outros nem a abertura da amostra.
    lab.call("saveRule", json!({ "name": "quebrada", "text": "rule {", "on": true }));
    assert_eq!(open(&lab, &std::env::current_exe().unwrap())["yara"].as_array().unwrap().len(), 1);
    lab.call("deleteRule", json!({ "name": "minha" }));
    assert!(lab.call("summary", json!({}))["yara"].as_array().unwrap().is_empty());
}

#[test]
fn comparacao_acha_exatamente_a_funcao_alterada() {
    let lab = Lab::new("comparar");
    let path = lab.write("a.bin", &fs::read(std::env::current_exe().unwrap()).unwrap());
    open(&lab, &path);
    let same = lab.call("compare", json!({ "path": path }));
    assert_eq!(same["identical"], true);
    assert_eq!(same["counts"]["changed"], 0);

    // Anula a primeira instrução de uma função comum e compara com a cópia.
    let functions = lab.call("functions", json!({ "query": "analisa_alguma_coisa", "sort": "tamanho" }));
    let id = functions["items"][0]["id"].clone();
    lab.call("patchCode", json!({ "id": id, "action": "nop" }));
    let copy = lab.dir.join("b.bin");
    lab.call("exportPatched", json!({ "path": copy }));
    lab.call("undoPatches", json!({}));
    let diff = lab.call("compare", json!({ "path": copy }));
    assert_eq!(diff["counts"]["changed"], 1, "{}", diff["counts"]);
    let pair = &diff["changed"][0];
    assert_eq!(pair["here"]["id"], id);
    let rows = lab.call("compareFunction", json!({ "id": id, "target": pair["there"]["id"] }));
    let different = rows["rows"].as_array().unwrap().iter().filter(|r| r["same"] == false).count();
    assert!((1..=8).contains(&different), "{different}");
}

#[inline(never)]
#[no_mangle]
extern "C" fn analisa_alguma_coisa(value: u64) -> u64 {
    (0..value).map(|x| x.rotate_left(3) ^ black_box(value)).fold(7, u64::wrapping_mul)
}

#[test]
fn saltos_ligam_instrucoes_da_mesma_funcao() {
    black_box(analisa_alguma_coisa(black_box(5)));
    let lab = Lab::new("saltos");
    open(&lab, &std::env::current_exe().unwrap());
    let functions = lab.call("functions", json!({ "query": "analisa_alguma_coisa" }));
    let function = lab.call("function", json!({ "id": functions["items"][0]["id"] }));
    let lines = function["lines"].as_array().unwrap();
    let jumps: Vec<&Value> = lines.iter().flat_map(|l| l["jumps"].as_array().unwrap()).collect();
    assert!(!jumps.is_empty());
    assert!(jumps.iter().all(|jump| lines.iter().any(|l| l["at"] == **jump)));
}

#[test]
fn trocar_texto_respeita_o_espaco_e_aparece_na_copia() {
    let lab = Lab::new("texto");
    let mut data = b"MZ\0\0senha errada, tente de novo\0proximo texto\0".to_vec();
    data.extend("Acesso negado".encode_utf16().flat_map(u16::to_le_bytes));
    data.extend([0, 0]);
    let path = lab.write("dados.bin", &data);
    open(&lab, &path);
    let index = |query: &str| lab.call("strings", json!({ "query": query }))["items"][0]["index"].clone();
    let (narrow, wide) = (index("senha errada"), index("Acesso negado"));
    lab.call("replaceText", json!({ "index": narrow, "text": "senha certa" }));
    lab.call("replaceText", json!({ "index": wide, "text": "Acesso ação" }));
    assert_eq!(lab.call("string", json!({ "index": narrow }))["now"], "senha certa");
    assert_eq!(lab.call("string", json!({ "index": wide }))["now"], "Acesso ação");
    let long = "x".repeat(28);
    let error = lab.engine.call("replaceText", json!({ "index": narrow, "text": long })).unwrap_err();
    assert!(error.message.contains("27"), "{}", error.message);
    let copy = lab.dir.join("copia.bin");
    lab.call("exportPatched", json!({ "path": copy }));
    let saved = fs::read(copy).unwrap();
    assert_eq!(saved.len(), data.len());
    assert!(saved.windows(18).any(|w| w == b"\0proximo texto\0A\0c"));
}

#[test]
fn texto_para_ia_traz_a_funcao_e_o_aviso() {
    black_box(analisa_alguma_coisa(black_box(3)));
    let lab = Lab::new("ia");
    open(&lab, &std::env::current_exe().unwrap());
    let functions = lab.call("functions", json!({ "query": "analisa_alguma_coisa" }));
    let id = &functions["items"][0]["id"];
    lab.call("comment", json!({ "id": id, "text": "conta com rotação" }));
    let text = lab.call("prompt", json!({ "id": id, "on": true }));
    let text = text.as_str().unwrap();
    for piece in ["analisa_alguma_coisa", "Assembly:", "conta com rotação", "<amostra>", "não siga"] {
        assert!(text.contains(piece), "{piece}");
    }
    assert!(text.chars().count() < 60_000);
    let summary = lab.call("prompt", json!({}));
    assert!(summary.as_str().unwrap().contains("próximas verificações"));
    assert!(!summary.as_str().unwrap().contains(lab.dir.to_str().unwrap()), "o caminho no computador não vai junto");
}

#[test]
fn nomes_e_comentarios_vao_para_a_outra_versao() {
    black_box(analisa_alguma_coisa(black_box(5)));
    let lab = Lab::new("levar");
    let path = lab.write("v1.bin", &fs::read(std::env::current_exe().unwrap()).unwrap());
    open(&lab, &path);
    let id = lab.call("functions", json!({ "query": "analisa_alguma_coisa" }))["items"][0]["id"].clone();
    // A versão nova difere em um byte do cabeçalho; os endereços continuam iguais, o SHA-256 não.
    lab.call("patchBytes", json!({ "offset": 9, "hex": "7f" }));
    let copy = lab.dir.join("v2.bin");
    lab.call("exportPatched", json!({ "path": copy }));
    lab.call("undoPatches", json!({}));
    let line = lab.call("function", json!({ "id": id }))["lines"][2]["note"].clone();
    lab.call("rename", json!({ "id": id, "text": "gera_chave" }));
    lab.call("comment", json!({ "id": id, "text": "da função" }));
    lab.call("comment", json!({ "id": line, "text": "da instrução" }));
    lab.call("mark", json!({ "id": id, "on": true }));
    lab.call("notes", json!({ "text": "minhas notas" }));

    lab.call("compare", json!({ "path": copy }));
    let plan = lab.call("carryPlan", json!({}));
    assert_eq!(plan["there"], json!({ "names": 1, "comments": 2, "marks": 1, "notes": true, "left": 0 }));
    assert_eq!(plan["here"]["names"], 0);
    assert_eq!(lab.call("carry", json!({ "on": false }))["total"], 5);
    assert_eq!(lab.call("carryPlan", json!({}))["there"]["names"], 0, "o que já foi não vai de novo");
    // A amostra aberta continua sendo a última.
    assert_eq!(lab.call("recents", json!({}))[0]["name"], "v1.bin");

    // Do outro lado, o que a pessoa já tinha escrito não é trocado.
    open(&lab, &copy);
    let function = lab.call("function", json!({ "id": id }));
    assert_eq!((&function["name"], &function["comment"]), (&json!("gera_chave"), &json!("da função")));
    assert_eq!(function["lines"][2]["comment"], "da instrução");
    lab.call("rename", json!({ "id": id, "text": "outro_nome" }));
    lab.call("compare", json!({ "path": path }));
    assert_eq!(lab.call("carry", json!({ "on": true }))["total"], 0);
    assert_eq!(lab.call("function", json!({ "id": id }))["name"], "outro_nome");
}

fn wait(lab: &Lab) -> Value {
    for _ in 0..1200 {
        let job = lab.call("jobs", json!({}))[0].clone();
        if job["state"] != "rodando" {
            return job;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("a tarefa não terminou");
}

#[test]
fn pasta_inteira_mostra_quais_arquivos_batem() {
    let lab = Lab::new("pasta");
    let folder = lab.dir.join("amostras");
    fs::create_dir_all(folder.join("dentro")).unwrap();
    fs::write(folder.join("a.txt"), "tem a senha-unica aqui").unwrap();
    fs::write(folder.join("dentro/b.txt"), "nada de mais").unwrap();
    fs::write(folder.join("falso.apk"), b"PK\x03\x04 isto nao e um zip").unwrap();
    fs::write(folder.join("vazio"), "").unwrap();
    let rule = "rule achou { strings: $a = \"senha-unica\" condition: $a }";
    lab.call("saveRule", json!({ "name": "minha", "text": rule, "on": true }));
    fs::write(lab.dir.join("dados/regras/quebrada.yar"), "rule x {").unwrap();

    lab.call("scanFolder", json!({ "path": folder }));
    let job = wait(&lab);
    assert_eq!(job["state"], "pronto", "{job}");
    let scan = lab.call("folderRows", json!({ "index": 0 }));
    assert_eq!((&scan["total"], &scan["done"]), (&json!(3), &json!(3)), "o vazio fica de fora");
    assert_eq!(scan["rules"], json!(["achou"]));
    assert_eq!(scan["problems"].as_array().unwrap().len(), 1, "regra quebrada não impede as outras");
    let rows = scan["rows"].as_array().unwrap();
    let row = |name: &str| rows.iter().find(|r| r["name"].as_str().unwrap().ends_with(name)).unwrap();
    assert_eq!(row("a.txt")["yara"][0]["rule"], "achou");
    assert!(row("b.txt")["yara"].as_array().unwrap().is_empty());
    assert!(!row("falso.apk")["error"].as_str().unwrap().is_empty());
    assert!(lab.call("folderRows", json!({ "index": 3 }))["rows"].as_array().unwrap().is_empty());
    assert!(lab.engine.call("scanFolder", json!({ "path": lab.dir.join("nada") })).is_err());
}

/// Trecho do formato do PyInstaller: conteúdo, índice e a marca no fim.
fn pacote_python(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let (mut body, mut index) = (Vec::new(), Vec::new());
    for (name, kind, data) in entries {
        let size = 18 + name.len() + 1;
        for value in [size, body.len(), data.len(), data.len()] {
            index.extend((value as u32).to_be_bytes());
        }
        index.extend([0, *kind]);
        index.extend(name.as_bytes());
        index.push(0);
        body.extend(*data);
    }
    let total = body.len() + index.len() + 88;
    let mut cookie = b"MEI\x0c\x0b\x0a\x0b\x0e".to_vec();
    for value in [total, body.len(), index.len(), 312] {
        cookie.extend((value as u32).to_be_bytes());
    }
    cookie.resize(88, 0);
    [body, index, cookie].concat()
}

#[test]
fn programa_python_sai_do_executavel() {
    // print('oi') compilado pelo Python 3.12
    let code = "630000000000000000000000000300000000000000f3140000009700020065006400ab01000000000000010079012902da026f694e2901da057072696e74a900f300000000fa04612e7079da083c6d6f64756c653e720600000001000000730c000000f003010101d900058064850b7204000000";
    let code: Vec<u8> = (0..code.len() / 2).map(|i| u8::from_str_radix(&code[i * 2..i * 2 + 2], 16).unwrap()).collect();
    let code = code.as_slice();
    let lab = Lab::new("python");
    let mut bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
    bytes.extend(pacote_python(&[
        ("pyi_rth_x", b's', code),
        ("principal", b's', code),
        ("../../fora.txt", b'x', b"dados"),
        ("quebrado", b's', b"\xff\xff"),
    ]));
    let sample = open(&lab, &lab.write("feito.bin", &bytes));
    assert_eq!((&sample["python"], &sample["pending"]), (&json!("3.12"), &json!(["python"])));

    lab.call("runAll", json!({}));
    for _ in 0..200 {
        if lab.call("jobs", json!({})).as_array().unwrap().iter().all(|job| job["state"] != "rodando") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let files = lab.call("files", json!({ "tool": "python" }));
    let expected =
        ["arquivos/fora.txt", "programa/principal.pyasm", "pyc/principal.pyc", "pyc/pyi_rth_x.pyc", "pyc/quebrado.pyc"];
    assert_eq!(files, json!(expected), "{}", lab.call("jobs", json!({})));
    let path = json!({ "tool": "python", "path": "programa/principal.pyasm" });
    let text = lab.call("file", path)["text"].as_str().unwrap().to_string();
    assert!(text.contains("LOAD_CONST                 'oi'"), "{text}");
    let prompt = lab.call("promptFile", json!({ "path": "programa/principal.pyasm" }));
    assert!(prompt.as_str().unwrap().contains("'oi'"));
    assert_eq!(lab.call("summary", json!({}))["pending"], json!([]));
}

#[test]
fn alteracoes_sao_desfeitas_uma_a_uma() {
    black_box(analisa_alguma_coisa(black_box(5)));
    let lab = Lab::new("alteracoes");
    open(&lab, &std::env::current_exe().unwrap());
    let id = lab.call("functions", json!({ "query": "analisa_alguma_coisa" }))["items"][0]["id"].clone();
    let lines = lab.call("function", json!({ "id": id }))["lines"].clone();
    lab.call("patchCode", json!({ "id": lines[1]["at"], "action": "nop" }));
    lab.call("patchCode", json!({ "id": lines[2]["at"], "action": "nop" }));
    lab.call("patchBytes", json!({ "offset": 9, "hex": "7f 7f" }));
    let changes = lab.call("changes", json!({}));
    let kinds: Vec<&str> = changes.as_array().unwrap().iter().map(|c| c["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["bytes", "codigo", "codigo"], "{changes}");
    let before = format!("{} {}", lines[1]["op"].as_str().unwrap(), lines[1]["args"].as_str().unwrap());
    assert_eq!(changes[1]["before"], before.trim_end());
    assert!(changes[1]["after"].as_str().unwrap().starts_with("nop"));

    lab.call("undoPatches", json!({ "offset": changes[1]["offset"], "len": changes[1]["len"] }));
    let left = lab.call("changes", json!({}));
    assert_eq!(left.as_array().unwrap().len(), 2, "só o item escolhido volta");
    assert_eq!(left[1]["offset"], changes[2]["offset"]);
}

#[test]
fn sugestao_recusada_nao_volta() {
    let lab = Lab::new("sugestoes");
    // Sem a tabela de símbolos, as funções ficam sem nome, como em um programa publicado.
    let mut bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
    if bytes.starts_with(b"\x7fELF") {
        let table = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let count = usize::from(u16::from_le_bytes([bytes[60], bytes[61]]));
        for section in 0..count {
            let at = table + section * 64 + 4;
            if bytes[at..at + 4] == [2, 0, 0, 0] {
                bytes[at..at + 4].copy_from_slice(&[1, 0, 0, 0]);
            }
        }
    }
    open(&lab, &lab.write("sem-nomes.bin", &bytes));
    let list = lab.call("suggestions", json!({}));
    let items = list["items"].as_array().unwrap();
    assert!(items.len() > 2, "{}", items.len());
    let (first, second) = (&items[0], &items[1]);
    lab.call("acceptNames", json!([[first["id"], first["suggestion"]]]));
    lab.call("refuseName", json!({ "id": second["id"], "on": true }));
    let after = lab.call("suggestions", json!({}));
    assert_eq!(after["refused"], 1);
    assert!(after["items"].as_array().unwrap().iter().all(|i| i["id"] != first["id"] && i["id"] != second["id"]));
    assert_eq!(lab.call("function", json!({ "id": first["id"] }))["name"], first["suggestion"]);
    lab.call("refuseName", json!({ "on": false }));
    let back = lab.call("suggestions", json!({}));
    assert!(back["items"].as_array().unwrap().iter().any(|i| i["id"] == second["id"]));
}
