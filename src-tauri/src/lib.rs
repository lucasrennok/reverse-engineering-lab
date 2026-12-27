use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::Manager;

const MAX_SIZE: u64 = 64 * 1024 * 1024;
const READ_BUFFER_SIZE: usize = 64 * 1024;
const MAX_STRINGS: usize = 200;
const MAX_STRING_LENGTH: usize = 4096;
const MAX_DECOMPILE_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAX_DECODED_APK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DECODED_APK_FILES: usize = 10_000;
const DECOMPILE_TIMEOUT: Duration = Duration::from_secs(11 * 60);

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

#[derive(Debug, Serialize)]
struct Decompilation {
    name: String,
    kind: String,
    tool: String,
    output: String,
}

#[derive(Debug, Serialize)]
struct LocalToolResult {
    name: String,
    tool: String,
    output_dir: String,
    file_count: usize,
    total_bytes: u64,
    files: Vec<String>,
}

struct TemporaryWorkspace(PathBuf);

impl Drop for TemporaryWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RemoveOnDrop {
    path: PathBuf,
    keep: bool,
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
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

#[tauri::command]
async fn decompile_path(
    path: String,
    ghidra_home: Option<String>,
    java_home: Option<String>,
) -> Result<Decompilation, String> {
    tauri::async_runtime::spawn_blocking(move || {
        decompile_binary(
            Path::new(&path),
            ghidra_home.as_deref(),
            java_home.as_deref(),
        )
    })
    .await
    .map_err(|error| format!("A tarefa de descompilação falhou: {error}"))?
}

#[tauri::command]
async fn decompile_apk_jadx(
    app: tauri::AppHandle,
    path: String,
    jadx_home: Option<String>,
    java_home: Option<String>,
) -> Result<LocalToolResult, String> {
    let data_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|error| format!("Não foi possível localizar os dados locais do app: {error}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        run_apk_tool(
            "jadx",
            Path::new(&path),
            &data_dir,
            jadx_home.as_deref(),
            java_home.as_deref(),
        )
    })
    .await
    .map_err(|error| format!("A tarefa JADX falhou: {error}"))?
}

#[tauri::command]
async fn decode_apktool(
    app: tauri::AppHandle,
    path: String,
    apktool_path: Option<String>,
    java_home: Option<String>,
) -> Result<LocalToolResult, String> {
    let data_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|error| format!("Não foi possível localizar os dados locais do app: {error}"))?;
    tauri::async_runtime::spawn_blocking(move || {
        run_apk_tool(
            "apktool",
            Path::new(&path),
            &data_dir,
            apktool_path.as_deref(),
            java_home.as_deref(),
        )
    })
    .await
    .map_err(|error| format!("A tarefa Apktool falhou: {error}"))?
}

#[tauri::command]
fn clear_recovered_outputs(app: tauri::AppHandle) -> Result<(), String> {
    let output_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|error| format!("Não foi possível localizar os dados do app: {error}"))?
        .join("recovered");
    if output_dir.exists() {
        fs::remove_dir_all(&output_dir)
            .map_err(|error| format!("Não foi possível apagar as saídas recuperadas: {error}"))?;
    }
    Ok(())
}

fn run_apk_tool(
    tool: &str,
    input_path: &Path,
    app_data_dir: &Path,
    configured_path: Option<&str>,
    java_home: Option<&str>,
) -> Result<LocalToolResult, String> {
    if !input_path.is_absolute() {
        return Err("O caminho do APK deve ser absoluto".into());
    }
    let mut input =
        File::open(input_path).map_err(|error| format!("Não foi possível abrir o APK: {error}"))?;
    let size = input
        .metadata()
        .map_err(|error| format!("Não foi possível ler os metadados do APK: {error}"))?
        .len();
    if size > MAX_SIZE {
        return Err("O limite inicial de entrada é 64 MiB por APK".into());
    }
    let mut magic = [0_u8; 4];
    let read = input
        .read(&mut magic)
        .map_err(|error| format!("Não foi possível ler o cabeçalho do APK: {error}"))?;
    if read < 4 || !magic.starts_with(b"PK") {
        return Err("O arquivo selecionado não possui um cabeçalho ZIP/APK válido".into());
    }
    drop(input);

    let executable = find_apk_tool(tool, configured_path)?;
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    let output_dir = app_data_dir
        .join("recovered")
        .join(format!("{tool}-{}-{unique}", std::process::id()));
    let output_guard = RemoveOnDrop {
        path: output_dir.clone(),
        keep: false,
    };
    fs::create_dir_all(
        output_dir
            .parent()
            .ok_or("Não foi possível preparar a pasta de saída")?,
    )
    .map_err(|error| format!("Não foi possível criar a pasta de saída: {error}"))?;
    let workspace_path = std::env::temp_dir().join(format!(
        "sentinel-lab-{tool}-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&workspace_path)
        .map_err(|error| format!("Não foi possível criar a pasta temporária: {error}"))?;
    let workspace = TemporaryWorkspace(workspace_path);
    let log_path = workspace.0.join("tool.log");
    let arguments = if tool == "jadx" {
        vec![
            "--threads-count".into(),
            "2".into(),
            "--output-dir".into(),
            output_dir.to_string_lossy().into_owned(),
            input_path.to_string_lossy().into_owned(),
        ]
    } else {
        vec![
            "d".into(),
            input_path.to_string_lossy().into_owned(),
            "-o".into(),
            output_dir.to_string_lossy().into_owned(),
        ]
    };
    let (executable, arguments) = if tool == "jadx"
        && executable
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jar"))
    {
        let java = find_java(java_home)?;
        let mut java_arguments = vec![
            "-cp".to_string(),
            executable.to_string_lossy().into_owned(),
            "jadx.cli.JadxCLI".to_string(),
        ];
        java_arguments.extend(arguments);
        (java, java_arguments)
    } else {
        (executable, arguments)
    };
    let mut command =
        build_local_tool_command(&executable, &arguments, java_home, &workspace.0, &log_path)?;
    run_limited_tool(&mut command, &output_dir, &log_path)?;
    let (file_count, total_bytes, files) = directory_summary(&output_dir)?;
    if file_count > MAX_DECODED_APK_FILES || total_bytes > MAX_DECODED_APK_BYTES {
        return Err("A saída excedeu o limite de 10.000 arquivos ou 256 MiB".into());
    }
    if file_count == 0 {
        return Err(format!("{tool} não produziu arquivos de saída"));
    }
    let name = input_path
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("APK local")
        .to_owned();
    let output = LocalToolResult {
        name,
        tool: if tool == "jadx" { "JADX" } else { "Apktool" }.into(),
        output_dir: output_dir.to_string_lossy().into_owned(),
        file_count,
        total_bytes,
        files,
    };
    let mut output_guard = output_guard;
    output_guard.keep = true;
    Ok(output)
}

fn decompile_binary(
    file_path: &Path,
    ghidra_home: Option<&str>,
    java_home: Option<&str>,
) -> Result<Decompilation, String> {
    if !file_path.is_absolute() {
        return Err("O caminho de descompilação deve ser absoluto".into());
    }
    let mut input = File::open(file_path)
        .map_err(|error| format!("Não foi possível abrir o binário: {error}"))?;
    let metadata = input
        .metadata()
        .map_err(|error| format!("Não foi possível ler os metadados: {error}"))?;
    if metadata.len() > MAX_SIZE {
        return Err("O limite inicial de descompilação é 64 MiB".into());
    }
    let mut magic = [0_u8; 4];
    let read = input
        .read(&mut magic)
        .map_err(|error| format!("Não foi possível ler o cabeçalho: {error}"))?;
    let kind = if read >= 2 && magic[..2] == *b"MZ" {
        "PE/EXE"
    } else if read == 4 && magic == *b"\x7fELF" {
        "ELF"
    } else {
        return Err("Ghidra aceita PE/EXE e ELF nesta integração. APK usa JADX/Apktool.".into());
    };
    drop(input);

    let headless = find_ghidra_headless(ghidra_home)?;
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    let workspace_path = std::env::temp_dir().join(format!(
        "sentinel-lab-ghidra-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&workspace_path)
        .map_err(|error| format!("Não foi possível criar a pasta temporária: {error}"))?;
    let workspace = TemporaryWorkspace(workspace_path);
    let script_dir = workspace.0.join("scripts");
    fs::create_dir_all(&script_dir)
        .map_err(|error| format!("Não foi possível preparar o script Ghidra: {error}"))?;
    fs::write(
        script_dir.join("ExportDecompilation.java"),
        include_str!("../scripts/ExportDecompilation.java"),
    )
    .map_err(|error| format!("Não foi possível preparar o script Ghidra: {error}"))?;

    let project_name = format!("SentinelLab-{}-{unique}", std::process::id());
    let output_path = workspace.0.join("decompilation.txt");
    let log_path = workspace.0.join("ghidra.log");
    let mut command = build_ghidra_command(
        &headless,
        &workspace.0,
        &project_name,
        file_path,
        &script_dir,
        &output_path,
        &log_path,
    )?;
    if let Some(home) = java_home {
        command.env("JAVA_HOME", home);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("Não foi possível iniciar Ghidra: {error}"))?;
    let started = Instant::now();
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("Falha aguardando o Ghidra: {error}"))?
        {
            if !status.success() {
                let details = read_log_tail(&log_path);
                return Err(if details.is_empty() {
                    format!("Ghidra encerrou com código {status}")
                } else {
                    format!("Ghidra falhou: {details}")
                });
            }
            break;
        }
        if started.elapsed() >= DECOMPILE_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("A análise excedeu o limite de 11 minutos e foi interrompida".into());
        }
        thread::sleep(Duration::from_millis(150));
    }

    let output_metadata = fs::metadata(&output_path)
        .map_err(|_| "Ghidra terminou sem produzir pseudocódigo; confira a compatibilidade do JDK e ghidra.log".to_string())?;
    if output_metadata.len() > MAX_DECOMPILE_OUTPUT_BYTES {
        return Err("A saída do Ghidra excedeu o limite de 1 MiB".into());
    }
    let output = fs::read_to_string(&output_path)
        .map_err(|error| format!("Não foi possível ler o resultado do Ghidra: {error}"))?;
    let name = file_path
        .file_name()
        .and_then(|part| part.to_str())
        .unwrap_or("binário local")
        .to_owned();
    Ok(Decompilation {
        name,
        kind: kind.to_owned(),
        tool: "Ghidra Headless".into(),
        output,
    })
}

fn find_ghidra_headless(configured_home: Option<&str>) -> Result<PathBuf, String> {
    let home = configured_home
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("GHIDRA_HOME").map(PathBuf::from))
        .ok_or_else(|| {
        "Ghidra não foi localizado. Instale o Ghidra e configure GHIDRA_HOME para a pasta extraída.".to_string()
    })?;
    let support = home.join("support");
    #[cfg(target_os = "windows")]
    let candidates = [
        support.join("analyzeHeadless.bat"),
        support.join("analyzeHeadless"),
    ];
    #[cfg(not(target_os = "windows"))]
    let candidates = [support.join("analyzeHeadless")];
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            "GHIDRA_HOME não contém support/analyzeHeadless; confira a pasta configurada.".into()
        })
}

fn find_apk_tool(tool: &str, configured_path: Option<&str>) -> Result<PathBuf, String> {
    let (environment, names): (&str, &[&str]) = if tool == "jadx" {
        #[cfg(target_os = "windows")]
        let names = &["jadx.bat", "jadx.exe"];
        #[cfg(not(target_os = "windows"))]
        let names = &["jadx"];
        ("JADX_HOME", names)
    } else {
        #[cfg(target_os = "windows")]
        let names = &["apktool.bat", "apktool.exe"];
        #[cfg(not(target_os = "windows"))]
        let names = &["apktool"];
        ("APKTOOL_PATH", names)
    };
    if let Some(path) = configured_path
        .map(PathBuf::from)
        .or_else(|| std::env::var_os(environment).map(PathBuf::from))
    {
        if path.is_file() {
            return Ok(path);
        }
        for base in [path.clone(), path.join("bin")] {
            for name in names {
                let candidate = base.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        if tool == "jadx" {
            let app_dir = path.join("app");
            if let Ok(entries) = fs::read_dir(app_dir) {
                for entry in entries.flatten() {
                    let candidate = entry.path();
                    let is_jadx_bundle = candidate
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.starts_with("jadx-gui-") && name.ends_with("-all.jar")
                        });
                    if is_jadx_bundle {
                        return Ok(candidate);
                    }
                }
            }
        }
        return Err(format!(
            "{tool} não foi encontrado no caminho definido por {environment}"
        ));
    }
    for directory in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        for name in names {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!(
        "{tool} não foi localizado. Instale a ferramenta e configure {environment}."
    ))
}

fn find_java(configured_home: Option<&str>) -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    let executable_name = "java.exe";
    #[cfg(not(target_os = "windows"))]
    let executable_name = "java";
    if let Some(home) = configured_home
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("JAVA_HOME").map(PathBuf::from))
    {
        let candidate = home.join("bin").join(executable_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    for directory in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let candidate = directory.join(executable_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err("Java não foi localizado. Configure JAVA_HOME ou adicione java ao PATH.".into())
}

fn build_local_tool_command(
    executable: &Path,
    arguments: &[String],
    java_home: Option<&str>,
    _workspace: &Path,
    log_path: &Path,
) -> Result<Command, String> {
    #[cfg(target_os = "windows")]
    {
        let runner_path = _workspace.join("run-local-tool.ps1");
        fs::write(&runner_path, include_str!("../scripts/run-local-tool.ps1"))
            .map_err(|error| format!("Não foi possível preparar o launcher: {error}"))?;
        let arguments_json = serde_json::to_string(arguments)
            .map_err(|error| format!("Não foi possível preparar argumentos: {error}"))?;
        let mut command = Command::new("powershell.exe");
        command
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(runner_path)
            .arg("-Executable")
            .arg(executable)
            .arg("-ArgumentsJson")
            .arg(arguments_json)
            .arg("-JavaHome")
            .arg(java_home.unwrap_or_default())
            .arg("-LogPath")
            .arg(log_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let log = File::create(log_path)
            .map_err(|error| format!("Não foi possível criar log temporário: {error}"))?;
        let error_log = log
            .try_clone()
            .map_err(|error| format!("Não foi possível preparar log temporário: {error}"))?;
        let mut command = Command::new(executable);
        command
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(error_log));
        if let Some(home) = java_home {
            command.env("JAVA_HOME", home);
        }
        Ok(command)
    }
}

fn run_limited_tool(
    command: &mut Command,
    output_dir: &Path,
    log_path: &Path,
) -> Result<(), String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("Não foi possível iniciar a ferramenta: {error}"))?;
    let started = Instant::now();
    let mut last_scan = Instant::now();
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| format!("Falha aguardando a ferramenta: {error}"))?
        {
            if !status.success() {
                let details = read_log_tail(log_path);
                return Err(if details.is_empty() {
                    format!("A ferramenta encerrou com código {status}")
                } else {
                    format!("A ferramenta falhou: {details}")
                });
            }
            return Ok(());
        }
        if started.elapsed() >= DECOMPILE_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("A ferramenta excedeu o limite de 11 minutos e foi interrompida".into());
        }
        if last_scan.elapsed() >= Duration::from_secs(2) && output_dir.exists() {
            let (files, bytes, _) = directory_summary(output_dir)?;
            if files > MAX_DECODED_APK_FILES || bytes > MAX_DECODED_APK_BYTES {
                let _ = child.kill();
                let _ = child.wait();
                return Err(
                    "A saída excedeu o limite de 10.000 arquivos ou 256 MiB; foi interrompida"
                        .into(),
                );
            }
            last_scan = Instant::now();
        }
        thread::sleep(Duration::from_millis(150));
    }
}

fn directory_summary(root: &Path) -> Result<(usize, u64, Vec<String>), String> {
    let mut pending = VecDeque::from([root.to_path_buf()]);
    let mut count = 0_usize;
    let mut bytes = 0_u64;
    let mut names = Vec::new();
    while let Some(directory) = pending.pop_front() {
        let entries = fs::read_dir(&directory)
            .map_err(|error| format!("Não foi possível ler a saída da ferramenta: {error}"))?;
        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;
            let entry_type = entry
                .file_type()
                .map_err(|error| format!("Não foi possível ler a saída: {error}"))?;
            if entry_type.is_symlink() {
                continue;
            }
            let entry_path = entry.path();
            if entry_type.is_dir() {
                pending.push_back(entry_path);
            } else if entry_type.is_file() {
                count += 1;
                bytes = bytes
                    .saturating_add(entry.metadata().map_err(|error| error.to_string())?.len());
                if names.len() < 100 {
                    names.push(
                        entry_path
                            .strip_prefix(root)
                            .unwrap_or(&entry_path)
                            .to_string_lossy()
                            .into_owned(),
                    );
                }
                if count > MAX_DECODED_APK_FILES || bytes > MAX_DECODED_APK_BYTES {
                    return Ok((count, bytes, names));
                }
            }
        }
    }
    names.sort();
    Ok((count, bytes, names))
}

fn build_ghidra_command(
    headless: &Path,
    project_location: &Path,
    project_name: &str,
    input_path: &Path,
    script_dir: &Path,
    output_path: &Path,
    log_path: &Path,
) -> Result<Command, String> {
    #[cfg(target_os = "windows")]
    {
        let runner_path = project_location.join("run-ghidra.ps1");
        fs::write(&runner_path, include_str!("../scripts/run-ghidra.ps1"))
            .map_err(|error| format!("Não foi possível preparar o launcher: {error}"))?;
        let mut command = Command::new("powershell.exe");
        command
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(runner_path)
            .arg("-BatchPath")
            .arg(headless)
            .arg("-ProjectLocation")
            .arg(project_location)
            .arg("-ProjectName")
            .arg(project_name)
            .arg("-InputPath")
            .arg(input_path)
            .arg("-ScriptDirectory")
            .arg(script_dir)
            .arg("-OutputPath")
            .arg(output_path)
            .arg("-LogPath")
            .arg(log_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(command)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let log = File::create(log_path)
            .map_err(|error| format!("Não foi possível criar log temporário: {error}"))?;
        let error_log = log
            .try_clone()
            .map_err(|error| format!("Não foi possível preparar log temporário: {error}"))?;
        let mut command = Command::new(headless);
        command
            .arg(project_location)
            .arg(project_name)
            .arg("-import")
            .arg(input_path)
            .arg("-scriptPath")
            .arg(script_dir)
            .arg("-postScript")
            .arg("ExportDecompilation.java")
            .arg(output_path)
            .arg("-deleteProject")
            .arg("-max-cpu")
            .arg("2")
            .arg("-analysisTimeoutPerFile")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(error_log));
        Ok(command)
    }
}

fn read_log_tail(path: &Path) -> String {
    fs::read_to_string(path)
        .map(|text| {
            let tail = text.chars().rev().take(4000).collect::<String>();
            tail.chars().rev().collect::<String>()
        })
        .unwrap_or_default()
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
        .invoke_handler(tauri::generate_handler![
            analyze_file,
            analyze_path,
            decompile_path,
            decompile_apk_jadx,
            decode_apktool,
            clear_recovered_outputs
        ])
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
    fn decompiler_rejects_relative_paths() {
        assert!(decompile_binary(Path::new("sample.exe"), None, None)
            .unwrap_err()
            .contains("absoluto"));
    }

    #[test]
    fn decompiler_rejects_unsupported_magic_before_looking_for_ghidra() {
        let path = std::env::temp_dir().join(format!(
            "sentinel-lab-{}-unsupported.bin",
            std::process::id()
        ));
        fs::write(&path, b"not a supported executable").unwrap();
        let error = decompile_binary(&path, None, None).unwrap_err();
        fs::remove_file(path).unwrap();
        assert!(error.contains("PE/EXE e ELF"));
    }

    #[test]
    fn apk_tool_rejects_relative_paths() {
        assert!(run_apk_tool(
            "jadx",
            Path::new("application.apk"),
            Path::new("/tmp"),
            None,
            None
        )
        .unwrap_err()
        .contains("absoluto"));
    }

    #[test]
    fn apk_tool_rejects_non_zip_input_before_looking_for_tools() {
        let path = std::env::temp_dir().join(format!(
            "sentinel-lab-{}-unsupported.apk",
            std::process::id()
        ));
        fs::write(&path, b"not an apk").unwrap();
        let error = run_apk_tool("jadx", &path, &std::env::temp_dir(), None, None).unwrap_err();
        fs::remove_file(path).unwrap();
        assert!(error.contains("ZIP/APK válido"));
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
