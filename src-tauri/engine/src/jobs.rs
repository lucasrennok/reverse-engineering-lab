//! Execução das ferramentas externas em segundo plano: saída ao vivo, progresso, cancelamento e tempo limite.

use crate::error::AppError;
use crate::store::now;
use crate::tools::quiet;
use regex::Regex;
use serde::Serialize;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const LOG_LINES: usize = 400;
const MAX_FINISHED: usize = 30;

static PERCENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)progress[o:]?.{0,40}?\b(\d{1,3})\s?%").expect("regra de progresso válida"));

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: u64,
    pub tool: String,
    pub label: String,
    pub sample: String,
    pub sample_name: String,
    /// "rodando", "pronto", "falhou" ou "cancelado".
    pub state: &'static str,
    pub started: u64,
    pub ended: u64,
    pub percent: Option<u8>,
    pub message: String,
    pub error: Option<AppError>,
    pub log: VecDeque<String>,
}

/// O que um trabalho do app usa para mostrar andamento e saber se foi cancelado.
pub struct Progress {
    jobs: Jobs,
    id: u64,
    slot: Arc<Slot>,
    area: String,
}

impl Progress {
    pub fn cancelled(&self) -> bool {
        self.slot.cancel.load(Ordering::Relaxed)
    }

    pub fn step(&self, done: usize, total: usize) {
        self.jobs.update(self.id, |job| job.percent = Some((done * 100 / total.max(1)).min(100) as u8));
    }

    pub fn line(&self, text: impl Into<String>) {
        self.jobs.update(self.id, |job| job.write(text.into()));
    }
}

impl Job {
    fn write(&mut self, line: String) {
        self.log.push_back(line);
        if self.log.len() > LOG_LINES {
            self.log.pop_front();
        }
    }
}

#[derive(Default)]
struct Slot {
    cancel: AtomicBool,
}

type List = Vec<(Job, Arc<Slot>)>;

#[derive(Clone, Default)]
pub struct Jobs {
    list: Arc<Mutex<List>>,
    next: Arc<AtomicU64>,
}

/// Como o processo terminou; quem chamou decide se a saída produzida serve.
pub enum Outcome {
    Finished { success: bool, code: String },
    Cancelled,
    TimedOut,
}

pub struct Start<'a> {
    pub tool: &'a str,
    pub label: String,
    pub sample: String,
    pub sample_name: String,
    pub limit: Duration,
}

impl Jobs {
    fn lock(&self) -> MutexGuard<'_, List> {
        self.list.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn update(&self, id: u64, change: impl FnOnce(&mut Job)) {
        if let Some((job, _)) = self.lock().iter_mut().find(|(job, _)| job.id == id) {
            change(job);
        }
    }

    pub fn list(&self) -> Vec<Job> {
        self.lock().iter().rev().map(|(job, _)| job.clone()).collect()
    }

    pub fn cancel(&self, id: u64) {
        if let Some((_, slot)) = self.lock().iter().find(|(job, _)| job.id == id) {
            slot.cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn cancel_all(&self) {
        for (_, slot) in self.lock().iter() {
            slot.cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn clear_finished(&self) {
        self.lock().retain(|(job, _)| job.state == "rodando");
    }

    pub fn running(&self, sample: &str, tool: &str) -> bool {
        self.lock().iter().any(|(job, _)| job.state == "rodando" && job.sample == sample && job.tool == tool)
    }

    pub fn busy(&self, sample: &str) -> bool {
        self.lock().iter().any(|(job, _)| job.state == "rodando" && job.sample == sample)
    }

    /// Inicia o comando e chama `finish` ao terminar. O texto devolvido vira a mensagem da tarefa.
    pub fn start<F>(&self, start: Start, mut command: Command, finish: F) -> u64
    where
        F: FnOnce(Outcome, &str) -> Result<String, AppError> + Send + 'static,
    {
        let tool = start.tool.to_string();
        let limit = start.limit;
        self.spawn(start, move |progress| {
            let result = progress.jobs.run(progress.id, &progress.slot, &mut command, limit, &tool);
            let cancelled = matches!(result, Ok(Outcome::Cancelled));
            let log = progress.jobs.log_of(progress.id);
            (result.and_then(|outcome| finish(outcome, &log)), cancelled)
        })
    }

    /// Trabalho do próprio app em segundo plano, que aparece em Tarefas como os das ferramentas.
    pub fn task<F>(&self, start: Start, work: F) -> u64
    where
        F: FnOnce(&Progress) -> Result<String, AppError> + Send + 'static,
    {
        self.spawn(start, move |progress| {
            let area = progress.area.clone();
            let result = catch_unwind(AssertUnwindSafe(|| work(progress)))
                .unwrap_or_else(|_| Err(AppError::new(&area, "A tarefa parou por um erro interno do app")));
            (result, progress.cancelled())
        })
    }

    pub fn state(&self, id: u64) -> Option<&'static str> {
        self.lock().iter().find(|(job, _)| job.id == id).map(|(job, _)| job.state)
    }

    fn spawn<F>(&self, start: Start, work: F) -> u64
    where
        F: FnOnce(&Progress) -> (Result<String, AppError>, bool) + Send + 'static,
    {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let slot = Arc::new(Slot::default());
        let progress = Progress { jobs: self.clone(), id, slot: slot.clone(), area: start.label.clone() };
        let job = Job {
            id,
            tool: start.tool.into(),
            label: start.label,
            sample: start.sample,
            sample_name: start.sample_name,
            state: "rodando",
            started: now(),
            ended: 0,
            percent: None,
            message: String::new(),
            error: None,
            log: VecDeque::new(),
        };
        {
            let mut list = self.lock();
            list.push((job, slot));
            while list.len() > MAX_FINISHED {
                let Some(at) = list.iter().position(|(job, _)| job.state != "rodando") else {
                    break;
                };
                list.remove(at);
            }
        }
        std::thread::spawn(move || {
            let (result, cancelled) = work(&progress);
            progress.jobs.update(id, |job| {
                job.ended = now();
                match result {
                    Ok(message) => {
                        job.state = if cancelled { "cancelado" } else { "pronto" };
                        job.message = message;
                        job.percent = None;
                    }
                    Err(error) => {
                        job.state = if cancelled { "cancelado" } else { "falhou" };
                        job.message.clone_from(&error.message);
                        job.error = Some(error);
                    }
                }
            });
        });
        id
    }

    fn log_of(&self, id: u64) -> String {
        self.lock()
            .iter()
            .find(|(job, _)| job.id == id)
            .map(|(job, _)| job.log.iter().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }

    fn run(
        &self,
        id: u64,
        slot: &Slot,
        command: &mut Command,
        limit: Duration,
        tool: &str,
    ) -> Result<Outcome, AppError> {
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(command, 0);
        let mut child = quiet(command).spawn().map_err(|error| {
            AppError::new(tool, "Não foi possível iniciar a ferramenta")
                .detail(error)
                .hint("Confira o caminho em Configurações > Ferramentas.")
                .page("configuracoes")
        })?;
        let readers =
            [child.stdout.take().map(|o| self.follow(id, o)), child.stderr.take().map(|e| self.follow(id, e))];
        let started = Instant::now();
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    break Outcome::Finished { success: status.success(), code: status.to_string() };
                }
                Ok(None) => {}
                Err(error) => {
                    kill_tree(&mut child);
                    return Err(AppError::new(tool, "O app perdeu o contato com a ferramenta").detail(error));
                }
            }
            if slot.cancel.load(Ordering::Relaxed) {
                kill_tree(&mut child);
                break Outcome::Cancelled;
            }
            if started.elapsed() > limit {
                kill_tree(&mut child);
                break Outcome::TimedOut;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        for reader in readers.into_iter().flatten() {
            let _ = reader.join();
        }
        Ok(outcome)
    }

    fn follow(&self, id: u64, stream: impl Read + Send + 'static) -> std::thread::JoinHandle<()> {
        let jobs = self.clone();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut raw = Vec::new();
            // Lê bytes, não texto: o Windows pode responder em outra codificação.
            while reader.by_ref().take(16_384).read_until(b'\n', &mut raw).is_ok_and(|n| n > 0) {
                let text = String::from_utf8_lossy(&raw);
                // Barras de progresso reescrevem a linha com \r; só o último trecho interessa.
                let line = text.trim_end().rsplit('\r').next().unwrap_or("").to_string();
                raw.clear();
                if line.trim().is_empty() {
                    continue;
                }
                let percent = PERCENT.captures(&line).and_then(|c| c[1].parse::<u8>().ok()).filter(|&p| p <= 100);
                jobs.update(id, |job| {
                    if percent.is_some() {
                        job.percent = percent;
                    }
                    job.write(line);
                });
            }
        })
    }
}

/// Encerra a ferramenta e tudo o que ela abriu. Matar só o .bat deixaria o Java rodando sozinho.
fn kill_tree(child: &mut Child) {
    let id = child.id().to_string();
    #[cfg(windows)]
    let _ = quiet(Command::new("taskkill").args(["/T", "/F", "/PID", &id])).output();
    #[cfg(unix)]
    let _ = Command::new("kill").args(["-9", "--", &format!("-{id}")]).output();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn run(script: &str, limit: Duration, cancel: bool) -> Job {
        let jobs = Jobs::default();
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        let start = Start { tool: "teste", label: "Teste".into(), sample: "a".into(), sample_name: "a".into(), limit };
        let id = jobs.start(start, command, |outcome, log| match outcome {
            Outcome::Finished { success: true, .. } => Ok("certo".into()),
            Outcome::Finished { code, .. } => Err(AppError::new("teste", code).detail(log)),
            Outcome::Cancelled => Ok("parado".into()),
            Outcome::TimedOut => Err(AppError::new("teste", "tempo esgotado")),
        });
        if cancel {
            jobs.cancel(id);
        }
        for _ in 0..200 {
            let job = jobs.list().remove(0);
            if job.state != "rodando" {
                return job;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("a tarefa não terminou");
    }

    #[test]
    fn guarda_saida_e_progresso() {
        let job = run("echo oi; echo 'progress: 5 of 10 (50%)' >&2", Duration::from_secs(5), false);
        assert_eq!(job.state, "pronto");
        assert_eq!(job.log.len(), 2);
    }

    #[test]
    fn falha_traz_a_saida_como_detalhe() {
        let job = run("echo quebrou; exit 3", Duration::from_secs(5), false);
        assert_eq!(job.state, "falhou");
        assert!(job.error.unwrap().detail.contains("quebrou"));
    }

    #[test]
    fn cancelar_e_tempo_limite_matam_os_processos_filhos() {
        assert_eq!(run("sleep 60 & wait", Duration::from_secs(50), true).state, "cancelado");
        assert_eq!(run("sleep 60 & wait", Duration::from_millis(200), false).message, "tempo esgotado");
    }

    #[test]
    fn tarefa_do_app_cancela_e_nao_derruba_o_programa() {
        let jobs = Jobs::default();
        let start = || Start {
            tool: "app",
            label: "Teste".into(),
            sample: String::new(),
            sample_name: String::new(),
            limit: Duration::MAX,
        };
        let id = jobs.task(start(), |progress| {
            while !progress.cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok("parou".into())
        });
        assert_eq!(jobs.state(id), Some("rodando"));
        jobs.cancel(id);
        let broken = jobs.task(start(), |_| panic!("de propósito"));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(jobs.state(id), Some("cancelado"));
        assert_eq!(jobs.state(broken), Some("falhou"));
    }

    #[test]
    fn comando_inexistente_vira_erro_explicado() {
        let jobs = Jobs::default();
        let start = Start {
            tool: "x",
            label: "x".into(),
            sample: "a".into(),
            sample_name: "a".into(),
            limit: Duration::from_secs(1),
        };
        jobs.start(start, Command::new("/nao/existe"), |_, _| Ok(String::new()));
        std::thread::sleep(Duration::from_millis(300));
        let job = jobs.list().remove(0);
        assert_eq!(job.state, "falhou");
        assert_eq!(job.error.unwrap().page, "configuracoes");
    }
}
