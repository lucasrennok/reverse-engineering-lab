//! Motor do Sentinel Lab. A interface conversa com ele por um único ponto: `Engine::call`.
//! Nenhuma amostra é executada: tudo aqui é leitura de bytes e, quando pedido, ferramentas externas de análise.

pub mod analyze;
pub mod android;
mod bytes;
mod changes;
mod compare;
pub mod error;
mod folder;
pub mod jobs;
pub mod model;
pub mod native;
pub mod outputs;
mod prompt;
pub mod python;
pub mod report;
mod rules;
pub mod settings;
pub mod store;
mod strings;
mod suggest;
pub mod tools;
pub mod view;
mod yara;

use error::{AppError, Result};
use folder::Scan;
use jobs::{Jobs, Outcome, Progress, Start};
use model::{parse_addr, Analysis, Arch, Kind};
use outputs::PseudoMap;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use settings::Settings;
use std::collections::HashMap;
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;
use store::{Parent, Project, Store};
use tools::Toolset;
use view::View;
use yara::Rules;

/// Amostra aberta e o trabalho salvo dela.
struct Session {
    analysis: Arc<Analysis>,
    project: Project,
    pseudo: PseudoMap,
    /// O que as regras YARA salvas encontraram.
    yara: Vec<Value>,
    other: Option<Other>,
}

/// Outra amostra, aberta só para comparar.
struct Other {
    analysis: Arc<Analysis>,
    project: Project,
    pairs: Vec<compare::Pair>,
}

impl Other {
    fn view(&self) -> View<'_> {
        View { analysis: &self.analysis, project: &self.project }
    }
}

pub struct Engine {
    store: Store,
    settings: RwLock<Settings>,
    session: Mutex<Option<Session>>,
    tools: Mutex<Toolset>,
    jobs: Jobs,
    rules: Rules,
    folder: Arc<Mutex<Scan>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn args<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|e| AppError::new("App", "Pedido inválido da interface").detail(e))
}

fn address(text: &str) -> Result<u64> {
    parse_addr(text).ok_or_else(|| AppError::new("Navegação", format!("Endereço inválido: {text}")))
}

fn reply<T: serde::Serialize>(value: T) -> Result<Value> {
    serde_json::to_value(value).map_err(|e| AppError::new("App", "Resposta inválida do motor").detail(e))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Args {
    path: String,
    name: String,
    id: String,
    query: String,
    sort: String,
    only: String,
    category: String,
    used: bool,
    index: usize,
    offset: u64,
    len: usize,
    from: u64,
    text: String,
    tool: String,
    target: String,
    job: u64,
    event: Option<u64>,
    on: bool,
    action: String,
    hex: String,
    format: String,
    sha256: String,
    kind: String,
    detail: String,
}

impl Engine {
    pub fn new(dir: PathBuf) -> Arc<Self> {
        let store = Store::open(dir);
        let settings = RwLock::new(store.settings());
        let rules = Rules { dir: store.dir.join("regras") };
        Arc::new(Self {
            store,
            settings,
            session: Mutex::new(None),
            tools: Mutex::new(Toolset::default()),
            jobs: Jobs::default(),
            rules,
            folder: Arc::default(),
        })
    }

    pub fn shutdown(&self) {
        self.jobs.cancel_all();
        // Dá tempo de as ferramentas serem encerradas antes de o app fechar.
        std::thread::sleep(Duration::from_millis(400));
    }

    /// Executa um comando da interface. Erros e falhas internas vão para o registro.
    pub fn call(self: &Arc<Self>, command: &str, value: Value) -> Result<Value> {
        let result = catch_unwind(AssertUnwindSafe(|| self.dispatch(command, value))).unwrap_or_else(|panic| {
            let detail = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(ToString::to_string))
                .unwrap_or_default();
            Err(AppError::new("App", "O app encontrou um erro interno").detail(format!("{command}: {detail}")).hint(
                "A análise continua aberta. Se acontecer sempre com o mesmo arquivo, copie este erro e abra uma issue.",
            ))
        });
        if let Err(error) = &result {
            let sample = lock(&self.session).as_ref().map(|s| s.project.name.clone()).unwrap_or_default();
            self.store.log("erro", &sample, error.clone());
        }
        result
    }

    fn settings(&self) -> Settings {
        self.settings.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn dispatch(self: &Arc<Self>, command: &str, value: Value) -> Result<Value> {
        match command {
            "saveSettings" => return self.save_settings(args(value)?),
            "addPatches" => return self.add_patches(args(value)?),
            "acceptNames" => return self.accept_names(args(value)?),
            _ => {}
        }
        let a: Args = args(value)?;
        match command {
            "start" => Ok(json!({
                "settings": self.settings(), "defaults": Settings::default(), "dataDir": self.store.dir.display().to_string(),
                "version": option_env!("SENTINEL_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")), "recents": self.recents(), "current": self.current(),
            })),
            "recents" => Ok(self.recents()),
            "open" => self.open(Path::new(&a.path), None),
            "openEntry" => self.open_entry(&a.name),
            "openOutput" => self.open_output(&a.tool, &a.path),
            "close" => {
                *lock(&self.session) = None;
                Ok(Value::Null)
            }
            "summary" => Ok(self.current()),
            "functions" => {
                self.with(|s| Ok(s.view().functions(&a.query, &a.sort, &a.only, |id| s.pseudo.contains_key(&id))))
            }
            "function" => self.function(&a.id),
            "locate" => self.locate(&a.id),
            "strings" => self.with(|s| Ok(s.view().strings(&a.query, &a.category, a.used))),
            "string" => {
                self.with(|s| s.view().string(a.index).ok_or_else(|| AppError::new("Textos", "Texto não encontrado")))
            }
            "imports" => self.with(|s| Ok(s.view().imports())),
            "users" => self.with(|s| Ok(json!(s.view().users(address(&a.id)?, a.len.max(1) as u64)))),
            "hex" => self.hex(a.offset, a.len.min(65_536)),
            "findBytes" => self.find_bytes(&a.query, a.from),
            "search" => self.search(&a.query),
            "package" => self.with(package),
            "files" => self.files(&a.tool),
            "file" => self.file(&a.tool, &a.path),
            "grep" => self.grep(&a.tool, &a.query),
            "rename" => self.edit(|p| put(&mut p.names, &a.id, &a.text)),
            "comment" => self.edit(|p| put(&mut p.comments, &a.id, &a.text)),
            "mark" => self.edit(|p| {
                if a.on {
                    p.marks.insert(a.id.clone());
                } else {
                    p.marks.remove(&a.id);
                }
            }),
            "suggestions" => {
                self.with(|s| Ok(json!({ "items": suggest::list(&s.view()), "refused": s.project.refused.len() })))
            }
            // Sem `on`, volta a sugerir para todas as recusadas.
            "refuseName" => self.edit(|p| {
                if a.on {
                    p.refused.insert(a.id.clone());
                } else {
                    p.refused.clear();
                }
            }),
            "changes" => self.changes(),
            "promptFile" => self.prompt_file(&a.path),
            "notes" => self.edit(|p| p.notes.clone_from(&a.text)),
            "patchCode" => self.patch_code(&a.id, &a.action),
            "patchBytes" => self.patch_bytes(a.offset, &a.hex),
            "undoPatches" => self.undo_patches(a.offset, a.len),
            "exportPatched" => self.export_patched(Path::new(&a.path)),
            "report" => self.report(&a.format, &a.path),
            "replaceText" => self.replace_text(a.index, &a.text),
            "saveFile" => self.save_file(&a.path, Some(&a.text)),
            "undoFile" => self.save_file(&a.path, None),
            "exportRebuilt" => self.export_rebuilt(Path::new(&a.path)),
            "prompt" => self.prompt(&a.id, a.on),
            "compare" => self.compare(Path::new(&a.path)),
            "compareFunction" => self.compare_function(&a.id, &a.target),
            "carryPlan" => self.carry_plan(),
            "carry" => self.carry(a.on),
            "scanFolder" => self.scan_folder(Path::new(&a.path)),
            "folderRows" => Ok(lock(&self.folder).rows(a.index)),
            "rules" => Ok(json!(self.rules.list())),
            "readRule" => Ok(json!(self.rules.read(&a.name)?)),
            "saveRule" => {
                self.rules.save(&a.name, &a.text, a.on)?;
                self.scan_rules()
            }
            "deleteRule" => {
                self.rules.delete(&a.name)?;
                self.scan_rules()
            }
            "checkRule" => Ok(yara::check(&a.text)),
            "testRule" => {
                // O teste pode demorar; não segura a amostra enquanto isso.
                let analysis = self.with(|s| Ok(s.analysis.clone()))?;
                Ok(json!(yara::scan(&analysis, &yara::Ready::new("Esta regra", &a.text)?)?))
            }
            "snippet" => self.snippet(&a),
            "tools" => reply(&lock(&self.tools).statuses),
            "detectTools" => self.detect_tools(),
            "run" => self.run(&a.tool, &a.target),
            "runAll" => self.run_all(),
            "jobs" => reply(self.jobs.list()),
            "cancelJob" => {
                self.jobs.cancel(a.job);
                Ok(Value::Null)
            }
            "clearJobs" => {
                self.jobs.clear_finished();
                Ok(Value::Null)
            }
            "events" => reply(self.store.events()),
            "clearEvents" => {
                self.store.clear_events(a.event);
                Ok(Value::Null)
            }
            "reportProblem" => {
                self.store.log("erro", "", AppError::new("Interface", a.text).detail(a.detail));
                Ok(Value::Null)
            }
            "forget" => self.forget(&a.sha256),
            "usage" => reply(store::dir_size(&self.store.dir)),
            "reveal" => self.reveal(&a.kind),
            _ => Err(AppError::new("App", format!("Comando desconhecido: {command}"))),
        }
    }

    // ---- Amostra -------------------------------------------------------

    fn with<T>(&self, action: impl FnOnce(&Session) -> Result<T>) -> Result<T> {
        lock(&self.session).as_ref().map_or_else(|| Err(no_sample()), action)
    }

    /// Altera o trabalho salvo e grava na hora.
    fn edit(&self, change: impl FnOnce(&mut Project)) -> Result<Value> {
        let mut guard = lock(&self.session);
        let session = guard.as_mut().ok_or_else(no_sample)?;
        change(&mut session.project);
        self.store.save_project(&session.project)?;
        Ok(json!({ "patches": session.project.patches.len() }))
    }

    /// Aceita sugestões de nome. Quem já ganhou um nome nesse meio tempo não muda.
    fn accept_names(&self, list: Vec<(String, String)>) -> Result<Value> {
        self.edit(|p| {
            for (id, name) in list {
                if !p.names.contains_key(&id) {
                    put(&mut p.names, &id, &name);
                }
            }
        })
    }

    fn open(&self, path: &Path, parent: Option<Parent>) -> Result<Value> {
        let analysis = Arc::new(analyze::load(path, &self.settings())?);
        let mut project = self.store.project(&analysis.sha256);
        project.sha256.clone_from(&analysis.sha256);
        project.name.clone_from(&analysis.name);
        project.path = analysis.path.display().to_string();
        project.kind = analysis.kind.label().into();
        project.size = analysis.bytes.len() as u64;
        project.opened_at = store::now();
        if parent.is_some() {
            project.parent = parent;
        }
        self.store.save_project(&project)?;
        for warning in &analysis.warnings {
            self.store.log("aviso", &analysis.name, AppError::new("Análise", warning));
        }
        let (yara, problems) = self.rules.scan_all(&analysis);
        for problem in problems {
            self.store.log("aviso", &analysis.name, problem);
        }
        let mut session = Session { analysis, project, pseudo: PseudoMap::new(), yara, other: None };
        self.load_pseudo(&mut session);
        *lock(&self.session) = Some(session);
        Ok(self.current())
    }

    fn open_entry(&self, entry: &str) -> Result<Value> {
        let (analysis, parent) = self.with(|s| {
            Ok((
                s.analysis.clone(),
                Parent { name: s.project.name.clone(), path: s.project.path.clone(), entry: entry.into() },
            ))
        })?;
        let mut archive = android::open(&analysis.bytes)?;
        let data = android::read(&mut archive, entry)?;
        // O nome vem do ZIP e pode ter "../"; só letras, números e pontuação simples são mantidos.
        let name: String =
            entry.chars().map(|c| if c.is_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
        let dir = self.store.sample_dir(&analysis.sha256).join("itens");
        let path = dir.join(name.trim_start_matches('.'));
        fs::create_dir_all(&dir)
            .and_then(|()| fs::write(&path, data))
            .map_err(|e| AppError::new("Abrir item", "Não foi possível extrair o item").detail(e))?;
        self.open(&path, Some(parent))
    }

    fn open_output(&self, tool: &str, relative: &str) -> Result<Value> {
        let parent = self.with(|s| {
            Ok(Parent { name: s.project.name.clone(), path: s.project.path.clone(), entry: relative.into() })
        })?;
        let path = outputs::inside(&self.output(tool)?, relative)?;
        self.open(&path, Some(parent))
    }

    fn recents(&self) -> Value {
        let list: Vec<Value> = self
            .store
            .projects()
            .into_iter()
            .take(50)
            .map(|p| {
                json!({
                    "sha256": p.sha256, "name": p.name, "path": p.path, "kind": p.kind, "size": p.size, "openedAt": p.opened_at,
                    "exists": Path::new(&p.path).is_file(), "parent": p.parent.map(|x| x.name),
                    "work": p.names.len() + p.comments.len() + p.marks.len() + usize::from(!p.notes.is_empty()),
                    "patches": p.patches.len(),
                })
            })
            .collect();
        json!(list)
    }

    fn current(&self) -> Value {
        let guard = lock(&self.session);
        let Some(s) = guard.as_ref() else { return Value::Null };
        let a = &s.analysis;
        json!({
            "name": a.name, "path": s.project.path, "kind": a.kind, "kindLabel": a.kind.label(), "size": a.bytes.len(),
            "md5": a.md5, "sha1": a.sha1, "sha256": a.sha256, "facts": a.facts, "protections": a.protections,
            "sections": a.sections, "findings": a.findings, "map": a.map, "warnings": a.warnings,
            "bits": a.native.as_ref().map(|n| n.bits),
            "canPatch": a.native.as_ref().is_some_and(|n| matches!(n.arch, Arch::X86 | Arch::Arm64)),
            "entry": a.native.as_ref().and_then(|n| n.entry).filter(|_| a.kind != Kind::Dotnet).map(|e| format!("0x{e:x}")),
            "counts": {
                "functions": a.functions.iter().filter(|f| !f.thunk).count(), "strings": a.strings.len(),
                "imports": a.imports.len(), "exports": a.exports.len(),
                "entries": a.package.as_ref().map_or(0, |p| p.entries.len()), "decompiled": s.pseudo.len(),
            },
            "edits": self.edits(&a.sha256), "rebuilt": self.rebuilt(&a.sha256),
            "yara": s.yara, "canGraph": !a.native.as_ref().is_some_and(|n| matches!(n.arch, Arch::Arm | Arch::Unsupported)),
            "outputs": self.output_folders(&a.sha256),
            "python": a.python.map(|p| p.version()),
            "tools": tools_for(a.kind), "pending": self.pending(a), "notes": s.project.notes, "patches": s.project.patches.len(), "parent": s.project.parent,
        })
    }

    fn forget(&self, sha256: &str) -> Result<Value> {
        if self.jobs.busy(sha256) {
            return Err(AppError::new("Histórico", "Há uma tarefa rodando para esta amostra")
                .hint("Cancele a tarefa em Tarefas e tente de novo."));
        }
        let mut guard = lock(&self.session);
        if guard.as_ref().is_some_and(|s| s.project.sha256 == sha256) {
            *guard = None;
        }
        self.store.forget(sha256)?;
        Ok(Value::Null)
    }

    // ---- Código --------------------------------------------------------

    fn function(&self, id: &str) -> Result<Value> {
        let id = address(id)?;
        let (mut value, sha256, class, place) = self.with(|s| {
            let mut value = s
                .view()
                .function(id)
                .ok_or_else(|| AppError::new("Código", format!("Não há função conhecida em 0x{id:x}")))?;
            value["pseudo"] = s.pseudo.get(&id).map_or(Value::Null, |p| {
                let view = s.view();
                let base = s.analysis.native.as_ref().map_or(0, |n| n.base);
                let own = s.analysis.function(id).map(|f| view.name(f)).unwrap_or_default();
                let code = outputs::relabel(p, base, &own, |va| s.analysis.function(va).map(|f| view.name(f)));
                json!({ "tool": "ghidra", "code": code })
            });
            let class = s.analysis.function(id).filter(|_| !s.analysis.dex.is_empty()).map(|f| f.group.clone());
            let (d, m) = android::dex::split_id(id);
            let place = s.analysis.dex.get(d).and_then(|file| {
                let method = file.methods.get(m)?;
                Some((file.name.clone(), method.class.clone(), method.name.clone(), method.signature.clone()))
            });
            Ok((value, s.analysis.sha256.clone(), class, place))
        })?;
        if let Some((dex, class, name, signature)) = place {
            let root = self.store.sample_dir(&sha256).join("apktool");
            value["smali"] = outputs::smali(&root, &dex, &class, &name, &signature)
                .map_or(Value::Null, |(path, line)| json!({ "path": path, "line": line }));
        }
        if let Some(class) = class {
            // Classes internas ficam no arquivo da classe de fora.
            let outer = class.split('$').next().unwrap_or(&class).replace('.', "/");
            let relative = format!("sources/{outer}.java");
            let root = self.store.sample_dir(&sha256).join("jadx");
            if let Ok((code, _)) = outputs::inside(&root, &relative).and_then(|p| outputs::text(&p)) {
                let name = value["originalName"].as_str().unwrap_or("").to_string();
                let line = method_line(&code, &class, &name);
                value["pseudo"] = json!({ "tool": "jadx", "path": relative, "code": code, "line": line });
            }
        }
        Ok(value)
    }

    /// Descobre a melhor tela para um endereço: função, texto ou bytes.
    fn locate(&self, id: &str) -> Result<Value> {
        let id = address(id)?;
        self.with(|s| {
            let a = &s.analysis;
            let view = s.view();
            if let Some(function) = view.owner(id) {
                return Ok(
                    json!({ "page": "codigo", "id": format!("0x{:x}", function.id), "at": format!("0x{id:x}") }),
                );
            }
            if let Some((index, _)) = a.string_at(id) {
                return Ok(json!({ "page": "textos", "index": index }));
            }
            if a.import(id).is_some() {
                return Ok(json!({ "page": "importacoes", "id": format!("0x{id:x}") }));
            }
            let offset = a.offset_of(id).or_else(|| (id < a.bytes.len() as u64).then_some(id));
            offset.map(|offset| json!({ "page": "bytes", "offset": offset })).ok_or_else(|| {
                AppError::new("Navegação", format!("0x{id:x} não fica dentro do arquivo"))
                    .hint("Pode ser um endereço que só existe com o programa carregado na memória.")
            })
        })
    }

    fn load_pseudo(&self, session: &mut Session) {
        if let Some(native) = &session.analysis.native {
            let path = self.store.sample_dir(&session.analysis.sha256).join("ghidra").join("funcoes.jsonl");
            session.pseudo = outputs::pseudocode(&path, native.base);
        }
    }

    // ---- Bytes e alterações -------------------------------------------

    fn hex(&self, offset: u64, len: usize) -> Result<Value> {
        self.with(|s| {
            let bytes = s.view().patched(offset, len);
            let end = offset + bytes.len() as u64;
            let changed: Vec<u64> = s.project.patches.range(offset..end).map(|(at, _)| *at).collect();
            Ok(json!({
                "offset": offset, "total": s.analysis.bytes.len(), "hex": bytes::hex(&bytes), "changed": changed,
                "address": s.analysis.va_of(offset).map(|va| format!("0x{va:x}")),
            }))
        })
    }

    /// "4d 5a" procura bytes; "texto" (com aspas) procura o texto em ASCII e UTF-16.
    fn find_bytes(&self, query: &str, from: u64) -> Result<Value> {
        let quoted = query.trim().strip_prefix('"').map(|q| q.strip_suffix('"').unwrap_or(q));
        let needles = match (quoted, bytes::parse_hex(query)) {
            (None, Some(bytes)) => vec![bytes],
            (text, _) => {
                let text = text.unwrap_or(query);
                vec![text.as_bytes().to_vec(), text.encode_utf16().flat_map(u16::to_le_bytes).collect()]
            }
        };
        if needles[0].is_empty() {
            return Err(AppError::new("Bytes", "Digite bytes em hexadecimal (4d 5a) ou um texto"));
        }
        self.with(|s| {
            let data = &s.analysis.bytes;
            let search =
                |from: usize| needles.iter().filter_map(|n| bytes::find(data, n, from).map(|at| (at, n.len()))).min();
            // Chegando ao fim, volta ao começo.
            let hit = search(from as usize).map(|h| (h, false)).or_else(|| search(0).map(|h| (h, true)));
            Ok(hit.map_or(Value::Null, |((at, len), wrapped)| json!({ "offset": at, "len": len, "wrapped": wrapped })))
        })
    }

    fn patch_code(&self, id: &str, action: &str) -> Result<Value> {
        let va = address(id)?;
        let (offset, bytes) = self.with(|s| {
            let native = s.analysis.native.as_ref().ok_or_else(only_native)?;
            let offset = s.analysis.offset_of(va).ok_or_else(only_native)?;
            let current = s.view().patched(offset, 16);
            let line = native::code::disassemble(&current, va, native.arch, native.bits, false, 1)
                .into_iter()
                .next()
                .ok_or_else(only_native)?;
            let mut bytes = current[..line.len].to_vec();
            match (action, native.arch) {
                ("nop", Arch::X86) => bytes.fill(0x90),
                ("nop", Arch::Arm64) => bytes = vec![0x1f, 0x20, 0x03, 0xd5],
                ("inverter", _) => invert(&mut bytes, native.arch).ok_or_else(|| {
                    AppError::new("Alterar código", "Só dá para inverter um salto condicional (je, jne, jg...)")
                })?,
                _ => return Err(only_native()),
            }
            Ok((offset, bytes))
        })?;
        self.write_patch(offset, &bytes)
    }

    fn patch_bytes(&self, offset: u64, hex: &str) -> Result<Value> {
        let bytes = bytes::parse_hex(hex)
            .ok_or_else(|| AppError::new("Alterar bytes", "Escreva os bytes em hexadecimal, como 90 90 C3"))?;
        self.write_patch(offset, &bytes)
    }

    fn add_patches(&self, list: Vec<(u64, u8)>) -> Result<Value> {
        for (offset, byte) in list {
            self.write_patch(offset, &[byte])?;
        }
        self.edit(|_| {})
    }

    fn write_patch(&self, offset: u64, bytes: &[u8]) -> Result<Value> {
        let analysis = self.with(|s| Ok(s.analysis.clone()))?;
        let originals = usize::try_from(offset)
            .ok()
            .and_then(|at| analysis.bytes.get(at..at.checked_add(bytes.len())?))
            .ok_or_else(|| AppError::new("Alterar bytes", "A alteração passaria do fim do arquivo"))?;
        self.edit(|p| {
            for (index, (&old, &new)) in originals.iter().zip(bytes).enumerate() {
                let at = offset + index as u64;
                if old == new {
                    p.patches.remove(&at);
                } else {
                    p.patches.insert(at, (old, new));
                }
            }
        })
    }

    /// Troca um texto dentro do executável. O novo precisa caber no espaço do antigo.
    fn replace_text(&self, index: usize, new: &str) -> Result<Value> {
        let area = "Trocar texto";
        let (offset, room, wide) = self.with(|s| {
            let text = s.analysis.strings.get(index).ok_or_else(|| AppError::new(area, "Texto não encontrado"))?;
            let (offset, room) = s.view().text_range(text).ok_or_else(|| {
                AppError::new(area, "Este texto está dentro de um pacote compactado")
                    .hint("Em APK, extraia com o Apktool, edite o Smali ou o strings.xml e remonte.")
            })?;
            Ok((offset, room, text.source == "UTF-16"))
        })?;
        let mut bytes: Vec<u8> = if wide {
            if new.chars().any(|c| u32::from(c) > 0xffff) {
                return Err(AppError::new(area, "Este texto não aceita emojis"));
            }
            new.encode_utf16().flat_map(u16::to_le_bytes).collect()
        } else {
            new.as_bytes().to_vec()
        };
        if bytes.len() > room {
            let unit = if wide { 2 } else { 1 };
            return Err(AppError::new(area, format!("O novo texto precisa ter no máximo {} letras", room / unit))
                .hint("Num executável os textos ficam colados uns nos outros: passar do tamanho estragaria o seguinte. Letras com acento podem contar por duas."));
        }
        // O zero encerra o texto em C e C++; o resto do espaço fica vazio.
        bytes.resize(room, 0);
        self.write_patch(offset, &bytes)
    }

    /// Tudo o que foi mudado, no executável ou nos arquivos extraídos do APK.
    fn changes(&self) -> Result<Value> {
        let (mut items, sha256) = self.with(|s| {
            let items: Vec<Value> = changes::list(&s.view()).into_iter().map(|item| json!(item)).collect();
            Ok((items, s.analysis.sha256.clone()))
        })?;
        let dir = self.store.sample_dir(&sha256);
        let files = self.edits(&sha256);
        items.extend(files.iter().map(|path| changes::file(&dir.join("apktool-original"), &dir.join("apktool"), path)));
        Ok(json!(items))
    }

    /// Com `len` 0, desfaz todas.
    fn undo_patches(&self, offset: u64, len: usize) -> Result<Value> {
        self.edit(|p| {
            if len == 0 {
                p.patches.clear();
            } else {
                p.patches.retain(|&at, _| at < offset || at >= offset + len as u64);
            }
        })
    }

    fn export_patched(&self, path: &Path) -> Result<Value> {
        let area = "Salvar cópia alterada";
        self.with(|s| {
            let original = fs::canonicalize(&s.analysis.path).ok();
            if original.is_some() && original == fs::canonicalize(path).ok() {
                return Err(AppError::new(area, "Escolha outro nome: o app nunca grava por cima do original"));
            }
            let bytes = s.view().patched(0, s.analysis.bytes.len());
            fs::write(path, bytes).map_err(|e| AppError::new(area, "Não foi possível gravar a cópia").detail(e))?;
            Ok(json!(path.display().to_string()))
        })
    }

    // ---- Pesquisa ------------------------------------------------------

    fn search(&self, query: &str) -> Result<Value> {
        const LIMIT: usize = 12;
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(json!([]));
        }
        let mut hits = Vec::new();
        let hit = |group: &str, title: &str, detail: &str, go: Value| {
            let short = |t: &str| t.chars().take(180).collect::<String>();
            json!({ "group": group, "title": short(title), "detail": short(detail), "go": go })
        };
        let sha256 = self.with(|s| {
            let a = &s.analysis;
            let view = s.view();
            if let Some(id) = parse_addr(&needle).filter(|_| needle.starts_with("0x") || needle.len() >= 5) {
                if a.section_at(id).is_some() || id < a.bytes.len() as u64 {
                    hits.push(hit(
                        "Endereço",
                        &format!("Ir para 0x{id:x}"),
                        "",
                        json!({ "address": format!("0x{id:x}") }),
                    ));
                }
            }
            let mut functions: Vec<_> = a
                .functions
                .iter()
                .filter_map(|f| {
                    let name = view.name(f);
                    let comment = s.project.comments.get(&format!("0x{:x}", f.id));
                    let full = format!("{}.{name}", f.group).to_lowercase();
                    let found = name.to_lowercase().contains(&needle)
                        || a.native.is_none() && full.contains(&needle)
                        || comment.is_some_and(|c| c.to_lowercase().contains(&needle));
                    found.then_some((f, name))
                })
                .collect();
            // Nome exato primeiro, depois os que começam com o termo, depois os mais curtos.
            functions.sort_by_cached_key(|(_, name)| {
                let name = name.to_lowercase();
                (name != needle, !name.starts_with(&needle), !name.contains(&needle), name.len())
            });
            for (f, name) in functions.into_iter().take(LIMIT) {
                let id = format!("0x{:x}", f.id);
                let detail = if a.native.is_some() { &id } else { &f.group };
                hits.push(hit("Funções", &name, detail, json!({ "page": "codigo", "id": id })));
            }
            let imports = a.imports.iter().filter(|i| {
                i.name.to_lowercase().contains(&needle)
                    || a.native.is_none() && i.library.to_lowercase().contains(&needle)
            });
            for i in imports.take(LIMIT) {
                hits.push(hit(
                    "Importações",
                    &i.name,
                    &i.library,
                    json!({ "page": "importacoes", "id": format!("0x{:x}", i.id) }),
                ));
            }
            let texts = a.strings.iter().enumerate().filter(|(_, t)| t.value.to_lowercase().contains(&needle));
            for (index, t) in texts.take(LIMIT) {
                hits.push(hit("Textos", &t.value, &t.source, json!({ "page": "textos", "index": index })));
            }
            for entry in a
                .package
                .iter()
                .flat_map(|p| &p.entries)
                .filter(|e| e.name.to_lowercase().contains(&needle))
                .take(LIMIT)
            {
                hits.push(hit("Arquivos do pacote", &entry.name, "", json!({ "page": "pacote", "entry": entry.name })));
            }
            let mut code = 0;
            for (id, p) in &s.pseudo {
                if code >= LIMIT {
                    break;
                }
                if let Some(line) = p.code.lines().find(|l| l.to_lowercase().contains(&needle)) {
                    let name = a.function(*id).map_or_else(|| p.name.clone(), |f| view.name(f));
                    hits.push(hit(
                        "Código recuperado",
                        line.trim(),
                        &name,
                        json!({ "page": "codigo", "id": format!("0x{id:x}"), "find": query.trim() }),
                    ));
                    code += 1;
                }
            }
            if s.project.notes.to_lowercase().contains(&needle) {
                hits.push(hit("Anotações", "Suas anotações", "", json!({ "page": "relatorio" })));
            }
            Ok(a.sha256.clone())
        })?;
        if needle.chars().count() >= 3 {
            for tool in self.output_folders(&sha256) {
                let root = self.store.sample_dir(&sha256).join(tool);
                for m in outputs::grep(&root, tool, &needle, LIMIT, Duration::from_millis(1500)) {
                    let detail = format!("{}:{}", m.path, m.line);
                    hits.push(hit(
                        "Código recuperado",
                        &m.text,
                        &detail,
                        json!({ "page": "codigo", "tool": tool, "path": m.path, "line": m.line }),
                    ));
                }
            }
        }
        Ok(json!(hits))
    }

    // ---- Comparação e regras -------------------------------------------

    fn compare(&self, path: &Path) -> Result<Value> {
        let area = "Comparar";
        let (mine, project) = self.with(|s| Ok((s.analysis.clone(), s.project.clone())))?;
        let theirs = Arc::new(analyze::load(path, &self.settings())?);
        let native = |a: &Analysis| a.native.as_ref().map(|n| n.arch);
        if native(&mine) != native(&theirs) || mine.functions.is_empty() != theirs.functions.is_empty() {
            return Err(AppError::new(area, "Os dois arquivos são de tipos diferentes")
                .detail(format!("{} e {}", mine.kind.label(), theirs.kind.label()))
                .hint("Compare duas versões do mesmo programa, na mesma arquitetura."));
        }
        let other = self.store.project(&theirs.sha256);
        let (result, pairs) = compare::summary(
            &View { analysis: &mine, project: &project },
            &View { analysis: &theirs, project: &other },
        );
        let mut guard = lock(&self.session);
        let session = guard.as_mut().filter(|s| s.analysis.sha256 == mine.sha256).ok_or_else(no_sample)?;
        session.other = Some(Other { analysis: theirs, project: other, pairs });
        Ok(result)
    }

    fn compare_function(&self, id: &str, other: &str) -> Result<Value> {
        let (id, target) = (address(id)?, address(other)?);
        self.with(|s| {
            compare::function(&s.view(), &s.other()?.view(), id, target)
                .ok_or_else(|| AppError::new("Comparar", "Função não encontrada"))
        })
    }

    /// O que dá para levar em cada direção.
    fn carry_plan(&self) -> Result<Value> {
        self.with(|s| {
            let other = s.other()?;
            if other.analysis.sha256 == s.analysis.sha256 {
                return Ok(json!({ "here": compare::Carry::default(), "there": compare::Carry::default() }));
            }
            let here = compare::carry(&other.view(), &s.view(), &other.pairs, true).1;
            let there = compare::carry(&s.view(), &other.view(), &other.pairs, false).1;
            Ok(json!({ "here": here, "there": there }))
        })
    }

    /// Leva nomes e comentários para a amostra aberta (`here`) ou para a comparada.
    fn carry(&self, here: bool) -> Result<Value> {
        let mut guard = lock(&self.session);
        let session = guard.as_mut().ok_or_else(no_sample)?;
        let other = session.other()?;
        if other.analysis.sha256 == session.analysis.sha256 {
            return Err(AppError::new("Comparar", "São o mesmo arquivo"));
        }
        let (from, to) = if here { (other.view(), session.view()) } else { (session.view(), other.view()) };
        let (mut project, done) = compare::carry(&from, &to, &other.pairs, here);
        if !here && project.sha256.is_empty() {
            // Ainda não tinha trabalho salvo. A data fica logo atrás para não virar a última aberta.
            let a = &other.analysis;
            project.sha256.clone_from(&a.sha256);
            project.name.clone_from(&a.name);
            project.path = a.path.display().to_string();
            project.kind = a.kind.label().into();
            project.size = a.bytes.len() as u64;
            project.opened_at = session.project.opened_at.saturating_sub(1);
        }
        self.store.save_project(&project)?;
        if here {
            session.project = project;
        } else if let Some(other) = &mut session.other {
            other.project = project;
        }
        Ok(json!({ "total": done.total(), "left": done.left }))
    }

    fn scan_rules(&self) -> Result<Value> {
        let Ok(analysis) = self.with(|s| Ok(s.analysis.clone())) else {
            return Ok(Value::Null);
        };
        // Problemas de compilação aparecem no próprio editor; aqui interessa o resultado.
        let (yara, _) = self.rules.scan_all(&analysis);
        let mut guard = lock(&self.session);
        if let Some(session) = guard.as_mut().filter(|s| s.analysis.sha256 == analysis.sha256) {
            session.yara = yara;
        }
        Ok(Value::Null)
    }

    /// Transforma um achado da análise em um pedaço de regra YARA.
    fn snippet(&self, a: &Args) -> Result<Value> {
        self.with(|s| {
            let analysis = &s.analysis;
            let missing = || AppError::new("Regras YARA", "Não há bytes no arquivo para usar aqui");
            let (kind, text) = match a.kind.as_str() {
                "texto" => ("texto", yara::text_snippet(analysis.strings.get(a.index).ok_or_else(missing)?)),
                "codigo" => {
                    let count = a.len.clamp(1, 40);
                    let code = yara::code_snippet(analysis, address(&a.id)?, &a.target, count).ok_or_else(missing)?;
                    ("codigo", code)
                }
                _ => {
                    let start = usize::try_from(a.offset).unwrap_or(usize::MAX);
                    let end = start.saturating_add(a.len.clamp(1, 64)).min(analysis.bytes.len());
                    ("bytes", yara::bytes_snippet(analysis.bytes.get(start..end).ok_or_else(missing)?))
                }
            };
            Ok(json!({ "kind": kind, "text": text }))
        })
    }

    // ---- Saída das ferramentas ----------------------------------------

    fn output_folders(&self, sha256: &str) -> Vec<&'static str> {
        let dir = self.store.sample_dir(sha256);
        outputs::FOLDERS
            .iter()
            .copied()
            .filter(|tool| {
                !self.jobs.running(sha256, tool) && fs::read_dir(dir.join(tool)).is_ok_and(|mut d| d.next().is_some())
            })
            .collect()
    }

    fn output(&self, tool: &str) -> Result<PathBuf> {
        if !outputs::FOLDERS.contains(&tool) {
            return Err(AppError::new("Ler código", format!("Ferramenta sem pasta de saída: {tool}")));
        }
        self.with(|s| Ok(self.store.sample_dir(&s.analysis.sha256).join(tool)))
    }

    fn files(&self, tool: &str) -> Result<Value> {
        Ok(json!(outputs::files(&self.output(tool)?)))
    }

    fn file(&self, tool: &str, relative: &str) -> Result<Value> {
        let (text, truncated) = outputs::text(&outputs::inside(&self.output(tool)?, relative)?)?;
        Ok(json!({ "path": relative, "text": text, "truncated": truncated }))
    }

    fn grep(&self, tool: &str, query: &str) -> Result<Value> {
        let needle = query.trim().to_lowercase();
        if needle.chars().count() < 2 {
            return Ok(json!([]));
        }
        reply(outputs::grep(&self.output(tool)?, tool, &needle, 500, Duration::from_secs(20)))
    }

    /// Só a saída do Apktool pode ser editada: é a única que volta a virar um APK.
    fn save_file(&self, relative: &str, text: Option<&str>) -> Result<Value> {
        let root = self.output("apktool")?;
        let backup = root.with_file_name("apktool-original");
        match text {
            Some(text) => outputs::write(&root, &backup, relative, text)?,
            None => outputs::undo(&root, &backup, relative)?,
        }
        Ok(Value::Null)
    }

    fn edits(&self, sha256: &str) -> Vec<String> {
        outputs::files(&self.store.sample_dir(sha256).join("apktool-original"))
    }

    /// Estado do APK remontado: vazio, "pronto" ou "velho" (algo foi editado depois dele).
    fn rebuilt(&self, sha256: &str) -> &'static str {
        let dir = self.store.sample_dir(sha256);
        let Ok(built) = fs::metadata(dir.join("remontado.apk")).and_then(|m| m.modified()) else {
            return "";
        };
        match outputs::newest(&dir.join("apktool"), &self.edits(sha256)) {
            Some(edited) if edited > built => "velho",
            _ => "pronto",
        }
    }

    fn export_rebuilt(&self, path: &Path) -> Result<Value> {
        let area = "Salvar APK";
        self.with(|s| {
            let built = self.store.sample_dir(&s.analysis.sha256).join("remontado.apk");
            if !built.is_file() {
                return Err(AppError::new(area, "O APK ainda não foi remontado"));
            }
            let original = fs::canonicalize(&s.analysis.path).ok();
            if original.is_some() && original == fs::canonicalize(path).ok() {
                return Err(AppError::new(area, "Escolha outro nome: o app nunca grava por cima do original"));
            }
            fs::copy(built, path).map_err(|e| AppError::new(area, "Não foi possível gravar o APK").detail(e))?;
            Ok(json!(path.display().to_string()))
        })
    }

    /// Texto pronto para colar em uma IA: a função indicada ou, sem ela, o resumo da análise.
    fn prompt(&self, id: &str, deep: bool) -> Result<Value> {
        if id.is_empty() {
            return self.with(|s| Ok(json!(prompt::summary(&s.view(), &s.yara))));
        }
        let function = self.function(id)?;
        self.with(|s| Ok(json!(prompt::function(&s.view(), &s.pseudo, &function, deep))))
    }

    /// Pedido para uma IA reescrever em Python a listagem de um módulo.
    fn prompt_file(&self, relative: &str) -> Result<Value> {
        let (text, _) = outputs::text(&outputs::inside(&self.output("python")?, relative)?)?;
        Ok(json!(prompt::python(&text)))
    }

    fn report(&self, format: &str, path: &str) -> Result<Value> {
        let text = self.with(|s| {
            Ok(match format {
                "json" => report::json(&s.view(), &s.yara),
                "md" => report::markdown(&s.view(), &s.yara),
                _ => report::html(&s.view(), &s.yara),
            })
        })?;
        if path.is_empty() {
            return Ok(json!(text));
        }
        fs::write(path, text).map_err(|e| {
            AppError::new("Relatório", "Não foi possível salvar o relatório").detail(format!("{path}: {e}"))
        })?;
        Ok(json!(path))
    }

    // ---- Ferramentas e tarefas ----------------------------------------

    fn detect_tools(&self) -> Result<Value> {
        let set = Toolset::detect(&self.settings());
        let statuses = reply(&set.statuses);
        *lock(&self.tools) = set;
        statuses
    }

    fn save_settings(&self, settings: Settings) -> Result<Value> {
        let settings = settings.sanitized();
        self.store.save_settings(&settings)?;
        *self.settings.write().unwrap_or_else(|e| e.into_inner()) = settings.clone();
        reply(settings)
    }

    /// Inicia uma ferramenta na amostra aberta. `target` pede uma função só (Ghidra).
    fn run(self: &Arc<Self>, tool: &str, target: &str) -> Result<Value> {
        let (analysis, name) = self.with(|s| Ok((s.analysis.clone(), s.project.name.clone())))?;
        Ok(json!(self.start_tool(&analysis, name, tool, target)?))
    }

    /// Ferramentas da análise completa que ainda não terminaram nesta amostra.
    fn pending(&self, analysis: &Analysis) -> Vec<&'static str> {
        let done = self.output_folders(&analysis.sha256);
        if analysis.python.is_some() {
            // O resto do arquivo é o carregador do PyInstaller; não vale o tempo do Ghidra.
            return if done.contains(&"python") { vec![] } else { vec!["python"] };
        }
        let ghidra = self.store.sample_dir(&analysis.sha256).join("ghidra").join("completo").is_file();
        tools_for(analysis.kind)
            .iter()
            .copied()
            // Em .NET o Ghidra só mostra o carregador; o código de verdade sai do ILSpy.
            .filter(|&tool| tool != "ghidra" || analysis.kind != Kind::Dotnet)
            .filter(|tool| if *tool == "ghidra" { !ghidra } else { !done.contains(tool) })
            .collect()
    }

    /// Roda, uma depois da outra, as ferramentas que faltam. Uma falha não impede as seguintes.
    fn run_all(self: &Arc<Self>) -> Result<Value> {
        let area = "Análise completa";
        let (analysis, name) = self.with(|s| Ok((s.analysis.clone(), s.project.name.clone())))?;
        if self.jobs.busy(&analysis.sha256) {
            return Err(AppError::new(area, "Já há uma tarefa rodando nesta amostra")
                .hint("Acompanhe em Tarefas.")
                .page("tarefas"));
        }
        let pending = self.pending(&analysis);
        if pending.is_empty() {
            return Err(AppError::new(area, "Não falta nenhuma ferramenta para este arquivo"));
        }
        if lock(&self.tools).statuses.is_empty() {
            self.detect_tools()?;
        }
        let ready: Vec<&str> = {
            let set = lock(&self.tools);
            let ok = |id: &str| id == "python" || set.statuses.iter().any(|s| s.id == id && s.state == "ok");
            pending.iter().copied().filter(|id| ok(id)).collect()
        };
        let label = |list: &[&str]| {
            let name = |id: &&str| if *id == "python" { python::NAME } else { tools::info(id).map_or("", |t| t.name) };
            list.iter().map(name).collect::<Vec<_>>().join(", ")
        };
        let missing = label(&pending.iter().copied().filter(|id| !ready.contains(id)).collect::<Vec<_>>());
        if ready.is_empty() {
            return Err(AppError::new(area, format!("Falta configurar: {missing}"))
                .hint("Veja em Configurações > Ferramentas.")
                .page("configuracoes"));
        }
        let start = Start {
            tool: "completa",
            label: format!("Análise completa de {name}"),
            sample: analysis.sha256.clone(),
            sample_name: name.clone(),
            limit: Duration::MAX,
        };
        let engine = Arc::clone(self);
        let id = self.jobs.task(start, move |progress| {
            let (mut done, mut failed) = (Vec::new(), Vec::new());
            for (at, tool) in ready.iter().copied().enumerate() {
                if progress.cancelled() {
                    break;
                }
                progress.step(at, ready.len());
                progress.line(format!("{} de {}: {}", at + 1, ready.len(), label(&[tool])));
                let state = match engine.start_tool(&analysis, name.clone(), tool, "") {
                    Ok(child) => engine.follow(child, progress),
                    Err(error) => {
                        progress.line(error.to_string());
                        engine.store.log("erro", &name, error);
                        "falhou"
                    }
                };
                progress.line(format!("{}: {state}", label(&[tool])));
                if state == "pronto" {
                    done.push(tool);
                } else {
                    failed.push(tool);
                }
            }
            if progress.cancelled() {
                return Err(AppError::new(area, "Cancelado por você"));
            }
            let mut message = Vec::new();
            for (title, list) in
                [("Pronto", label(&done)), ("Não terminou", label(&failed)), ("Não configurado", missing)]
            {
                if !list.is_empty() {
                    message.push(format!("{title}: {list}"));
                }
            }
            let message = message.join(". ");
            if done.is_empty() {
                return Err(AppError::new(area, message).hint("O motivo está na tarefa de cada ferramenta."));
            }
            Ok(message)
        });
        Ok(json!(id))
    }

    /// Espera uma tarefa terminar; cancelar a de fora cancela a de dentro.
    fn follow(&self, id: u64, progress: &Progress) -> &'static str {
        loop {
            match self.jobs.state(id) {
                Some("rodando") => {}
                Some(state) => return state,
                None => return "pronto",
            }
            if progress.cancelled() {
                self.jobs.cancel(id);
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    fn scan_folder(self: &Arc<Self>, folder: &Path) -> Result<Value> {
        if self.jobs.running("", "pasta") {
            return Err(AppError::new(folder::AREA, "Já há uma pasta sendo analisada")
                .hint("Espere ou cancele em Tarefas.")
                .page("tarefas"));
        }
        let list = folder::list(folder, &self.store.dir)?;
        let (rules, problems) = self.rules.ready();
        for problem in &problems {
            self.store.log("aviso", "", problem.clone());
        }
        *lock(&self.folder) = Scan::new(folder, &list, &rules, &problems);
        let start = Start {
            tool: "pasta",
            label: format!("Analisar pasta {}", folder.file_name().unwrap_or(folder.as_os_str()).to_string_lossy()),
            sample: String::new(),
            sample_name: String::new(),
            limit: Duration::MAX,
        };
        let (shared, settings) = (self.folder.clone(), self.settings());
        let id =
            self.jobs.task(start, move |progress| Ok(folder::run(&shared, &list.files, &rules, &settings, progress)));
        Ok(json!(id))
    }

    fn start_tool(self: &Arc<Self>, analysis: &Arc<Analysis>, name: String, tool: &str, target: &str) -> Result<u64> {
        if tool == "python" {
            return self.extract_python(analysis, name);
        }
        let path = PathBuf::from(self.store.project(&analysis.sha256).path);
        let job_tool = if tool == "remontar" { "apktool" } else { tool };
        let info = tools::info(job_tool)?;
        if !tools_for(analysis.kind).contains(&job_tool) {
            return Err(AppError::new(info.name, format!("O {} não trabalha com este tipo de arquivo", info.name)));
        }
        if self.jobs.running(&analysis.sha256, job_tool) || self.jobs.running(&analysis.sha256, tool) {
            return Err(AppError::new(info.name, format!("O {} já está rodando nesta amostra", info.name))
                .hint("Acompanhe em Tarefas.")
                .page("tarefas"));
        }
        if !path.is_file() {
            return Err(AppError::new(info.name, "O arquivo original não está mais no lugar")
                .detail(path.display())
                .hint("Devolva o arquivo para esse caminho ou abra a amostra de novo."));
        }
        let settings = self.settings();
        let set = lock(&self.tools).clone();
        let set = if set.statuses.is_empty() { Toolset::detect(&settings) } else { set };
        let dir = self.store.sample_dir(&analysis.sha256);
        let output = dir.join(job_tool);
        let mut start = Start {
            tool,
            label: format!("{} em {name}", info.name),
            sample: analysis.sha256.clone(),
            sample_name: name,
            limit: Duration::from_secs(u64::from(settings.tool_minutes) * 60),
        };
        let engine = Arc::clone(self);
        let sha256 = analysis.sha256.clone();
        let done = move |result: Result<String>| {
            engine.job_finished(&sha256, &result);
            result
        };
        let id = match tool {
            "ghidra" => {
                let (command, files) = ghidra_command(&set, &settings, analysis, &path, &output, target)?;
                if !target.is_empty() {
                    start.label = format!("Ghidra em uma função de {}", start.sample_name);
                }
                self.jobs.start(start, command, move |outcome, log| done(ghidra_result(&files, outcome, log)))
            }
            "remontar" => {
                let result = dir.join("remontado.apk");
                let unsigned = dir.join("remontado-sem-assinatura.apk");
                let command = set.apktool_build(&settings, &output, &unsigned)?;
                let key = self.store.dir.join("chave-de-teste.key");
                let _ = fs::remove_file(&result);
                let _ = fs::remove_file(&unsigned);
                start.label = format!("Remontar {}", start.sample_name);
                self.jobs.start(start, command, move |outcome, log| {
                    done(finished("Apktool", outcome, log).and_then(|ok| {
                        if !ok || !unsigned.is_file() {
                            return Err(failure("Apktool", "O Apktool não conseguiu remontar o APK", log).hint(
                                "Se você editou um Smali, o erro costuma trazer o arquivo e a linha, como Main.smali[42,4].",
                            ));
                        }
                        let signed = android::sign::key(&key)
                            .and_then(|key| android::sign::sign(&unsigned, &result, &key));
                        let _ = fs::remove_file(&unsigned);
                        signed.map(|()| "APK remontado e assinado com a chave de teste. Já pode salvar e instalar.".into())
                    }))
                })
            }
            _ => {
                let command = match tool {
                    "jadx" => set.jadx(&settings, &path, &output),
                    "apktool" => set.apktool_decode(&settings, &path, &output),
                    _ => set.ilspy(&path, &output),
                }?;
                store::remove_dir(&output)?;
                if tool == "apktool" {
                    // Extrair de novo recomeça do zero; a interface avisa antes se havia edições.
                    store::remove_dir(&dir.join("apktool-original"))?;
                    let _ = fs::remove_file(dir.join("remontado.apk"));
                }
                fs::create_dir_all(&output)
                    .map_err(|e| AppError::new(info.name, "Não foi possível criar a pasta de saída").detail(e))?;
                let area = info.name;
                self.jobs.start(start, command, move |outcome, log| done(folder_result(area, &output, outcome, log)))
            }
        };
        Ok(id)
    }

    /// O próprio app separa o pacote; não depende de ferramenta externa nem executa nada.
    fn extract_python(self: &Arc<Self>, analysis: &Arc<Analysis>, name: String) -> Result<u64> {
        if self.jobs.running(&analysis.sha256, "python") {
            return Err(AppError::new(python::AREA, "A extração já está rodando nesta amostra")
                .hint("Acompanhe em Tarefas.")
                .page("tarefas"));
        }
        let output = self.store.sample_dir(&analysis.sha256).join("python");
        let start = Start {
            tool: "python",
            label: format!("{} em {name}", python::NAME),
            sample: analysis.sha256.clone(),
            sample_name: name,
            limit: Duration::MAX,
        };
        let (engine, analysis) = (Arc::clone(self), analysis.clone());
        Ok(self.jobs.task(start, move |progress| {
            let result = store::remove_dir(&output).and_then(|()| python::extract(&analysis.bytes, &output, progress));
            if result.is_err() {
                // Meia extração pareceria completa.
                let _ = store::remove_dir(&output);
            }
            engine.job_finished(&analysis.sha256, &result);
            result
        }))
    }

    fn job_finished(&self, sha256: &str, result: &Result<String>) {
        let mut guard = lock(&self.session);
        if let Some(session) = guard.as_mut().filter(|s| s.analysis.sha256 == sha256) {
            self.load_pseudo(session);
        }
        let name = self.store.project(sha256).name;
        if let Err(error) = result {
            self.store.log("erro", &name, error.clone());
        }
    }

    /// Abre no gerenciador de arquivos ou no navegador. Só destinos conhecidos pelo app.
    fn reveal(&self, kind: &str) -> Result<Value> {
        let target = match kind {
            "dados" => self.store.dir.display().to_string(),
            "regras" => {
                let _ = fs::create_dir_all(self.rules.dir());
                self.rules.dir().display().to_string()
            }
            "logs" => self.store.dir.join("logs.txt").display().to_string(),
            "amostra" => self.with(|s| Ok(self.store.sample_dir(&s.analysis.sha256).display().to_string()))?,
            "pasta" => self.with(|s| {
                let path = Path::new(&s.project.path);
                Ok(path.parent().unwrap_or(path).display().to_string())
            })?,
            id if outputs::FOLDERS.contains(&id) => self.output(id)?.display().to_string(),
            id => tools::info(id.strip_prefix("site:").unwrap_or(id))?.site.to_string(),
        };
        let program = if cfg!(windows) { "explorer" } else { "xdg-open" };
        Command::new(program)
            .arg(&target)
            .spawn()
            .map_err(|e| AppError::new("App", "Não foi possível abrir").detail(format!("{target}: {e}")))?;
        Ok(json!(target))
    }
}

impl Session {
    fn other(&self) -> Result<&Other> {
        self.other.as_ref().ok_or_else(|| AppError::new("Comparar", "Escolha de novo o arquivo para comparar"))
    }

    fn view(&self) -> View<'_> {
        View { analysis: &self.analysis, project: &self.project }
    }
}

fn no_sample() -> AppError {
    AppError::new("App", "Nenhuma amostra aberta").hint("Abra um arquivo na página Início.").page("inicio")
}

fn only_native() -> AppError {
    AppError::new("Alterar código", "Só dá para alterar instruções x86, x64 e ARM64 que estejam no arquivo")
}

/// Texto vazio volta ao valor original.
fn put(map: &mut std::collections::BTreeMap<String, String>, id: &str, text: &str) {
    if text.trim().is_empty() {
        map.remove(id);
    } else {
        map.insert(id.into(), text.trim().into());
    }
}

/// Ferramentas que fazem sentido para cada tipo, da mais útil para a menos.
fn tools_for(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Pe | Kind::Elf | Kind::Raw => &["ghidra"],
        Kind::Dotnet => &["ilspy", "ghidra"],
        Kind::Apk => &["jadx", "apktool"],
        Kind::Dex | Kind::Jar => &["jadx"],
        Kind::Zip => &[],
    }
}

/// Troca a condição do salto (je ↔ jne, jg ↔ jle...).
fn invert(bytes: &mut [u8], arch: Arch) -> Option<()> {
    match (arch, bytes) {
        (Arch::X86, [op @ 0x70..=0x7f, _]) | (Arch::X86, [0x0f, op @ 0x80..=0x8f, ..]) => *op ^= 1,
        (Arch::Arm64, [low, .., 0x54]) if *low & 0x0f < 0x0e => *low ^= 1,
        // cbz ↔ cbnz e tbz ↔ tbnz
        (Arch::Arm64, [.., high]) if *high & 0x7c == 0x34 => *high ^= 1,
        _ => return None,
    }
    Some(())
}

/// Linha em que o método começa no código Java.
fn method_line(code: &str, class: &str, method: &str) -> Option<usize> {
    let simple = class.rsplit(['.', '$']).next().unwrap_or(class);
    let (name, constructor) = match method {
        "<init>" => (simple, true),
        "<clinit>" => return code.lines().position(|l| l.trim() == "static {").map(|i| i + 1),
        name => (name, false),
    };
    let needle = format!("{name}(");
    code.lines()
        .position(|line| {
            let line = line.trim();
            let Some(at) = line.find(&needle) else { return false };
            let before = &line[..at];
            line.ends_with('{')
                && !before.contains('=')
                && !before.contains('.')
                && (constructor || before.ends_with(' '))
        })
        .map(|i| i + 1)
}

fn failure(area: &str, message: &str, log: &str) -> AppError {
    AppError::new(area, message)
        .detail(log)
        .hint("O texto técnico abaixo é a resposta da ferramenta. As últimas linhas costumam dizer o motivo.")
        .page("tarefas")
}

/// Trata cancelamento e tempo esgotado; devolve se o processo terminou bem.
fn finished(area: &str, outcome: Outcome, log: &str) -> Result<bool> {
    match outcome {
        Outcome::Finished { success, .. } => Ok(success),
        Outcome::Cancelled => Err(AppError::new(area, "Cancelado por você")),
        Outcome::TimedOut => Err(failure(area, "A ferramenta passou do tempo limite e foi encerrada", log)
            .hint("Aumente o tempo em Configurações > Ferramentas ou peça uma função por vez.")
            .page("configuracoes")),
    }
}

fn folder_result(area: &str, output: &Path, outcome: Outcome, log: &str) -> Result<String> {
    let ok = finished(area, outcome, log)?;
    let count = outputs::files(output).len();
    match (count, ok) {
        (0, _) => Err(failure(area, &format!("O {area} terminou sem gerar arquivos"), log)),
        (_, true) => Ok(format!("{count} arquivos recuperados")),
        // O JADX termina com erro quando uma única classe falha, mesmo com o resto pronto.
        (_, false) => Ok(format!("{count} arquivos recuperados, com avisos em algumas partes (veja a saída)")),
    }
}

/// O pacote, com o método por onde cada componente do app começa a rodar.
fn package(session: &Session) -> Result<Value> {
    const STARTS: &[&str] = &["onCreate", "onReceive", "onStartCommand", "onHandleIntent", "onBind", "query"];
    let mut value = reply(&session.analysis.package)?;
    let mut starts: HashMap<&str, (usize, u64)> = HashMap::new();
    for f in &session.analysis.functions {
        let rank = STARTS.iter().position(|name| *name == f.name).unwrap_or(STARTS.len());
        let best = starts.entry(&f.group).or_insert((rank, f.id));
        if rank < best.0 {
            *best = (rank, f.id);
        }
    }
    for item in value["components"].as_array_mut().into_iter().flatten() {
        let start = item["name"].as_str().and_then(|name| starts.get(name));
        item["start"] = json!(start.map(|(_, id)| format!("0x{id:x}")));
    }
    Ok(value)
}

struct GhidraFiles {
    dir: PathBuf,
    result: PathBuf,
    copy: PathBuf,
    before: u64,
    single: bool,
}

fn ghidra_command(
    set: &Toolset,
    settings: &Settings,
    analysis: &Analysis,
    sample: &Path,
    dir: &Path,
    target: &str,
) -> Result<(Command, GhidraFiles)> {
    let io = |e: std::io::Error| AppError::new("Ghidra", "Não foi possível preparar a pasta de trabalho").detail(e);
    let mut command = set.ghidra(settings)?;
    let project = dir.join("projeto");
    let scripts = dir.join("scripts");
    fs::create_dir_all(&project).map_err(io)?;
    fs::create_dir_all(&scripts).map_err(io)?;
    fs::write(scripts.join("ExportFunctions.java"), include_str!("../scripts/ExportFunctions.java")).map_err(io)?;
    let result = dir.join("funcoes.jsonl");
    // Nome simples: caminhos com símbolos especiais quebram o .bat do Ghidra.
    let copy = dir.join("amostra.bin");
    let ready = project.join("amostra.gpr").is_file() && dir.join("importado").is_file();
    command.arg(&project).arg("amostra");
    if ready {
        for lock in ["amostra.lock", "amostra.lock~"] {
            let _ = fs::remove_file(project.join(lock));
        }
        command.args(["-process", "-noanalysis"]);
    } else {
        store::remove_dir(&project)?;
        fs::create_dir_all(&project).map_err(io)?;
        fs::copy(sample, &copy).map_err(io)?;
        let seconds = (settings.tool_minutes * 60 * 3 / 4).to_string();
        command.arg("-import").arg(&copy).args(["-analysisTimeoutPerFile", &seconds]);
    }
    let offsets = if target.is_empty() {
        "todas".to_string()
    } else {
        let base = analysis.native.as_ref().map_or(0, |n| n.base);
        format!("{:x}", address(target)?.saturating_sub(base))
    };
    command
        .arg("-scriptPath")
        .arg(&scripts)
        .args(["-postScript", "ExportFunctions.java"])
        .arg(&result)
        .args([&settings.ghidra_functions.to_string(), "30", &offsets])
        .args(["-max-cpu", &settings.threads().to_string()]);
    let before = fs::metadata(&result).map_or(0, |m| m.len());
    Ok((command, GhidraFiles { dir: dir.into(), result, copy, before, single: !target.is_empty() }))
}

fn ghidra_result(files: &GhidraFiles, outcome: Outcome, log: &str) -> Result<String> {
    let _ = fs::remove_file(&files.copy);
    let complete = matches!(outcome, Outcome::Finished { success: true, .. });
    let after = fs::metadata(&files.result).map_or(0, |m| m.len());
    let grew = after > files.before;
    if grew {
        // Se não der para reescrever, o arquivo repetido continua válido.
        let _ = outputs::compact(&files.result);
    }
    // O projeto só é reaproveitado quando o Ghidra o fechou direito.
    if complete && log.contains("REPORT: Save succeeded") {
        let _ = fs::write(files.dir.join("importado"), "");
    } else if !complete {
        let _ = fs::remove_file(files.dir.join("importado"));
    }
    let end = finished("Ghidra", outcome, log);
    if grew {
        return match end {
            Ok(_) if files.single => Ok("Função descompilada".into()),
            Ok(_) => {
                let _ = fs::write(files.dir.join("completo"), "");
                Ok("Pseudocódigo pronto".into())
            }
            // Cancelar no meio não joga fora o que já foi exportado.
            Err(_) => Ok("Interrompido, mas as funções já exportadas foram guardadas".into()),
        };
    }
    end?;
    Err(failure(
        "Ghidra",
        if files.single {
            "O Ghidra não encontrou uma função nesse endereço"
        } else {
            "O Ghidra terminou sem gerar pseudocódigo"
        },
        log,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverte_so_saltos_condicionais() {
        let mut je = [0x74, 0x05];
        assert!(invert(&mut je, Arch::X86).is_some());
        assert_eq!(je, [0x75, 0x05]);
        let mut jne = [0x0f, 0x85, 1, 0, 0, 0];
        invert(&mut jne, Arch::X86).unwrap();
        assert_eq!(jne[1], 0x84);
        assert!(invert(&mut [0xe8, 0, 0, 0, 0], Arch::X86).is_none());
        let mut beq = [0x40, 0, 0, 0x54];
        invert(&mut beq, Arch::Arm64).unwrap();
        assert_eq!(beq[0], 0x41);
        let mut cbz = [0x40, 0, 0, 0xb4];
        invert(&mut cbz, Arch::Arm64).unwrap();
        assert_eq!(cbz[3], 0xb5);
    }

    #[test]
    fn acha_a_linha_do_metodo_no_java() {
        let code = "class Main {\n  int x = run();\n  public Main(int a) {\n  }\n  void run() {\n    this.run();\n";
        assert_eq!(method_line(code, "a.b.Main", "run"), Some(5));
        assert_eq!(method_line(code, "a.b.Main", "<init>"), Some(3));
        assert_eq!(method_line(code, "a.b.Main", "nada"), None);
    }
}
