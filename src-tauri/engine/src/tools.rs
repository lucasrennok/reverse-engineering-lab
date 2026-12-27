//! Encontra Java, Ghidra, JADX, Apktool e ILSpy no computador e monta os comandos deles.

use crate::error::{AppError, Result};
use crate::settings::Settings;
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

pub struct ToolInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub purpose: &'static str,
    pub site: &'static str,
    /// Começo do nome das pastas ou arquivos procurados.
    prefixes: &'static [&'static str],
    variable: &'static str,
}

pub const TOOLS: &[ToolInfo] = &[
    ToolInfo {
        id: "java",
        name: "Java (JDK)",
        variable: "JAVA_HOME",
        prefixes: &["jdk", "java", "temurin", "zulu"],
        purpose: "Necessário para Ghidra, JADX e Apktool",
        site: "https://adoptium.net/temurin/releases/",
    },
    ToolInfo {
        id: "ghidra",
        name: "Ghidra",
        variable: "GHIDRA_HOME",
        prefixes: &["ghidra"],
        purpose: "Transforma EXE, DLL e ELF em pseudocódigo C",
        site: "https://github.com/NationalSecurityAgency/ghidra/releases",
    },
    ToolInfo {
        id: "jadx",
        name: "JADX",
        variable: "JADX_HOME",
        prefixes: &["jadx"],
        purpose: "Transforma APK, DEX e JAR em código Java",
        site: "https://github.com/skylot/jadx/releases",
    },
    ToolInfo {
        id: "apktool",
        name: "Apktool",
        variable: "APKTOOL_PATH",
        prefixes: &["apktool"],
        purpose: "Extrai Smali e recursos do APK e remonta depois de editar",
        site: "https://apktool.org/docs/install/",
    },
    ToolInfo {
        id: "ilspy",
        name: "ILSpy (ilspycmd)",
        variable: "ILSPY_PATH",
        prefixes: &["ilspycmd"],
        purpose: "Transforma programas .NET em código C#",
        site: "https://github.com/icsharpcode/ILSpy/tree/master/ICSharpCode.ILSpyCmd",
    },
];

pub fn info(id: &str) -> Result<&'static ToolInfo> {
    TOOLS
        .iter()
        .find(|t| t.id == id)
        .ok_or_else(|| AppError::new("Ferramentas", format!("Ferramenta desconhecida: {id}")))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub id: &'static str,
    pub name: &'static str,
    pub purpose: &'static str,
    pub site: &'static str,
    /// "ok", "falta" ou "problema".
    pub state: &'static str,
    pub path: String,
    pub version: String,
    /// "manual" ou "automatico".
    pub source: &'static str,
    pub message: String,
}

#[derive(Debug, Clone)]
struct Java {
    home: PathBuf,
    major: u32,
    version: String,
    jdk: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Toolset {
    pub statuses: Vec<Status>,
    javas: Vec<Java>,
    manual_java: bool,
}

const EXE: &str = if cfg!(windows) { ".exe" } else { "" };
const SCRIPT: &str = if cfg!(windows) { ".bat" } else { "" };

/// Pastas comuns que só agrupam outras; vale a pena olhar dentro delas.
const CONTAINERS: &[&str] = &[
    "tools",
    "tool",
    "apps",
    "programs",
    "programas",
    "ferramentas",
    "dev",
    "reverse",
    "reversing",
    "re",
    "ctf",
    "hacking",
    "eclipse adoptium",
    "java",
    "microsoft",
    "zulu",
    "bellsoft",
    "amazon corretto",
    "openjdk",
    "jvm",
    "scoop",
    "chocolatey",
    "lib",
    "bin",
    "current",
    ".dotnet",
];

static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\d+(?:\.\d+)+)").expect("regra de versão válida"));

fn version_in(text: &str) -> String {
    VERSION.find(text).map(|m| m.as_str().to_string()).unwrap_or_default()
}

fn version_key(text: &str) -> Vec<u32> {
    version_in(text).split('.').filter_map(|p| p.parse().ok()).collect()
}

fn children(dir: &Path) -> Vec<PathBuf> {
    let mut list: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    // Versões mais novas primeiro.
    list.sort_by_key(|p| std::cmp::Reverse((version_key(&file_name(p)), file_name(p))));
    list
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn roots() -> Vec<PathBuf> {
    let mut list = Vec::new();
    let mut env = |name: &str, tails: &[&str]| {
        if let Some(base) = std::env::var_os(name).map(PathBuf::from) {
            list.extend(tails.iter().map(|t| if t.is_empty() { base.clone() } else { base.join(t) }));
        }
    };
    if cfg!(windows) {
        env("ProgramFiles", &[""]);
        env("ProgramFiles(x86)", &[""]);
        env("LOCALAPPDATA", &["Programs", ""]);
        env("ProgramData", &["chocolatey\\lib"]);
        env("USERPROFILE", &["", "Downloads", "Desktop", "Documents", "scoop\\apps", ".dotnet\\tools", ".jdks"]);
        list.extend(('C'..='Z').map(|d| PathBuf::from(format!("{d}:\\"))).filter(|p| p.is_dir()));
    } else {
        env("HOME", &["", "Downloads", "Desktop", ".local/share", ".dotnet/tools", ".sdkman/candidates/java"]);
        list.extend(
            ["/opt", "/usr/lib/jvm", "/usr/share", "/usr/local", "/usr/local/bin", "/usr/bin"].map(PathBuf::from),
        );
    }
    list
}

/// Candidatos em ordem de confiança: variável de ambiente, PATH e pastas comuns.
fn candidates(tool: &ToolInfo) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::env::var_os(tool.variable).map(PathBuf::from).into_iter().collect();
    let command = match tool.id {
        "ghidra" => None,
        "java" => Some(format!("java{EXE}")),
        "ilspy" => Some(format!("ilspycmd{EXE}")),
        id => Some(format!("{id}{SCRIPT}")),
    };
    if let Some(command) = command {
        for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
            let file = dir.join(&command);
            if file.is_file() {
                // O PATH pode apontar para um atalho; o destino real mostra a instalação.
                found.push(fs::canonicalize(&file).map_or(file, simplify));
            }
        }
    }
    let matches = |path: &Path| tool.prefixes.iter().any(|p| file_name(path).starts_with(p));
    for root in roots() {
        for child in children(&root) {
            if CONTAINERS.contains(&file_name(&child).as_str()) && child.is_dir() {
                found.extend(children(&child).into_iter().filter(|p| matches(p)));
            }
            if matches(&child) {
                found.push(child);
            }
        }
    }
    let mut seen = BTreeSet::new();
    found.retain(|p| seen.insert(p.clone()));
    found
}

/// Tira o prefixo `\\?\` que o Windows acrescenta e que programas Java não entendem.
fn simplify(path: PathBuf) -> PathBuf {
    path.to_str().and_then(|p| p.strip_prefix(r"\\?\")).map(PathBuf::from).unwrap_or(path)
}

/// Aceita a pasta da ferramenta, uma pasta de dentro dela ou o próprio executável.
fn resolve(tool: &str, path: &Path) -> Option<PathBuf> {
    match tool {
        "java" => near(path, |dir| dir.join("bin").join(format!("java{EXE}")).is_file().then(|| dir.to_path_buf())),
        "ghidra" => near(path, |dir| {
            dir.join("support").join(format!("analyzeHeadless{SCRIPT}")).is_file().then(|| dir.to_path_buf())
        }),
        "jadx" => {
            if path.is_file() && is_jadx_jar(path) {
                return Some(path.to_path_buf());
            }
            near(path, |dir| {
                let places = [dir.join("lib"), dir.join("app"), dir.to_path_buf()];
                places
                    .iter()
                    .flat_map(|p| children(p))
                    .find(|p| is_jadx_jar(p))
                    .or_else(|| Some(dir.join("bin").join(format!("jadx{SCRIPT}"))).filter(|p| p.is_file()))
            })
        }
        "apktool" => {
            if path.is_file() && file_name(path).ends_with(".jar") {
                return Some(path.to_path_buf());
            }
            let dir = if path.is_file() { path.parent()? } else { path };
            children(dir)
                .into_iter()
                .find(|p| file_name(p).starts_with("apktool") && file_name(p).ends_with(".jar"))
                .or_else(|| (path.is_file() && file_name(path).starts_with("apktool")).then(|| path.to_path_buf()))
        }
        "ilspy" => {
            let file = if path.is_dir() { path.join(format!("ilspycmd{EXE}")) } else { path.to_path_buf() };
            (file.is_file() && file_name(&file).starts_with("ilspycmd")).then_some(file)
        }
        _ => None,
    }
}

/// Procura no caminho, nas duas pastas acima e nas pastas logo abaixo.
fn near(path: &Path, check: impl Fn(&Path) -> Option<PathBuf>) -> Option<PathBuf> {
    path.ancestors()
        .take(3)
        .filter(|dir| dir.is_dir() && dir.parent().is_some())
        .find_map(&check)
        .or_else(|| children(path).iter().filter(|p| p.is_dir()).find_map(|dir| check(dir)))
}

/// O JAR "all" traz a linha de comando; o .exe do JADX GUI é o mesmo JAR com um lançador na frente.
fn is_jadx_jar(path: &Path) -> bool {
    let name = file_name(path);
    name.starts_with("jadx")
        && (name.ends_with("-all.jar")
            || name.ends_with(".exe") && fs::metadata(path).is_ok_and(|m| m.len() > 5_000_000))
}

fn read_java(home: &Path) -> Option<Java> {
    let release = fs::read_to_string(home.join("release")).unwrap_or_default();
    let mut version = release
        .lines()
        .find_map(|line| line.strip_prefix("JAVA_VERSION="))
        .map(|v| v.trim_matches('"').to_string())
        .unwrap_or_default();
    if version.is_empty() {
        let output = quiet(Command::new(home.join("bin").join(format!("java{EXE}"))).arg("-version")).output().ok()?;
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        version = text.split('"').nth(1)?.to_string();
    }
    let parts: Vec<u32> = version.split(['.', '_', '-', '+']).filter_map(|p| p.parse().ok()).collect();
    // Até o Java 8 a versão era "1.8.0"; depois passou a ser "11.0.2".
    let major = match parts.as_slice() {
        [1, minor, ..] => *minor,
        [major, ..] => *major,
        [] => return None,
    };
    let jdk = home.join("bin").join(format!("javac{EXE}")).is_file();
    Some(Java { home: home.to_path_buf(), major, version, jdk })
}

fn ghidra_property(home: &Path, key: &str) -> Option<String> {
    let text = fs::read_to_string(home.join("Ghidra").join("application.properties")).ok()?;
    text.lines().find_map(|line| {
        let (name, value) = line.split_once('=')?;
        (name.trim() == key).then(|| value.trim().to_string())
    })
}

impl Toolset {
    pub fn detect(settings: &Settings) -> Self {
        let mut set = Self::default();
        for tool in TOOLS {
            let manual = settings.paths.get(tool.id).map(PathBuf::from);
            let found = match &manual {
                Some(path) => resolve(tool.id, path).into_iter().collect(),
                None if tool.id == "java" => {
                    let mut homes: Vec<PathBuf> = candidates(tool).iter().filter_map(|p| resolve("java", p)).collect();
                    let mut seen = BTreeSet::new();
                    homes.retain(|p| seen.insert(p.clone()));
                    homes
                }
                None => candidates(tool).iter().find_map(|p| resolve(tool.id, p)).into_iter().collect::<Vec<_>>(),
            };
            let status = set.status(tool, manual.as_deref(), &found);
            set.statuses.push(status);
        }
        set
    }

    fn status(&mut self, tool: &ToolInfo, manual: Option<&Path>, found: &[PathBuf]) -> Status {
        let mut status = Status {
            id: tool.id,
            name: tool.name,
            purpose: tool.purpose,
            site: tool.site,
            state: "falta",
            path: String::new(),
            version: String::new(),
            source: if manual.is_some() { "manual" } else { "automatico" },
            message: String::new(),
        };
        let Some(path) = found.first() else {
            if let Some(path) = manual {
                status.state = "problema";
                status.path = path.display().to_string();
                status.message =
                    format!("Não encontrei o {} nesse caminho. Escolha a pasta onde ele foi extraído.", tool.name);
            } else {
                status.message = "Não encontrado. Instale ou indique a pasta.".into();
            }
            return status;
        };
        status.path = path.display().to_string();
        status.state = "ok";
        let mut minimum = 8;
        match tool.id {
            "java" => {
                self.manual_java = manual.is_some();
                self.javas = found.iter().filter_map(|home| read_java(home)).collect();
                self.javas.sort_by_key(|j| std::cmp::Reverse((j.major, j.jdk)));
                let Some(java) = self.javas.first() else {
                    status.state = "problema";
                    status.message = "O Java foi encontrado, mas não respondeu.".into();
                    return status;
                };
                status.path = java.home.display().to_string();
                status.version.clone_from(&java.version);
                if self.javas.len() > 1 {
                    let mut list: Vec<String> = self.javas.iter().map(|j| j.major.to_string()).collect();
                    list.dedup();
                    if list.len() == 1 {
                        return status;
                    }
                    status.message = format!(
                        "Versões instaladas: {}. O app escolhe a adequada para cada ferramenta.",
                        list.join(", ")
                    );
                } else if !java.jdk {
                    status.message = "É só o ambiente de execução (JRE). O Ghidra precisa do JDK completo.".into();
                }
                return status;
            }
            "ghidra" => {
                status.version =
                    ghidra_property(path, "application.version").unwrap_or_else(|| version_in(&status.path));
                minimum = ghidra_java(path);
            }
            "jadx" => {
                status.version = version_in(&file_name(path));
                minimum = 11;
            }
            "apktool" => status.version = version_in(&file_name(path)),
            _ => return status,
        }
        if self.java(minimum, tool.id == "ghidra").is_none() {
            status.state = "problema";
            let kind = if tool.id == "ghidra" { "JDK" } else { "Java" };
            status.message = format!("Precisa do {kind} {minimum} ou mais novo, que não foi encontrado.");
        }
        status
    }

    fn java(&self, minimum: u32, jdk: bool) -> Option<&Java> {
        self.javas.iter().find(|j| j.major >= minimum && (j.jdk || !jdk))
    }

    pub fn path(&self, id: &str) -> Result<PathBuf> {
        let tool = info(id)?;
        let status = self.statuses.iter().find(|s| s.id == id);
        match status {
            Some(s) if s.state == "ok" => Ok(PathBuf::from(&s.path)),
            Some(s) => Err(AppError::new(tool.name, format!("O {} não está pronto para uso", tool.name))
                .detail(&s.message)
                .hint("Abra Configurações > Ferramentas, instale o que falta e clique em Procurar de novo.")
                .page("configuracoes")),
            None => Err(AppError::new(tool.name, "As ferramentas ainda estão sendo procuradas")),
        }
    }

    fn java_command(&self, settings: &Settings, minimum: u32, tool: &str) -> Result<Command> {
        let java = self.java(minimum, false).ok_or_else(|| {
            AppError::new(tool, format!("Precisa do Java {minimum} ou mais novo")).page("configuracoes")
        })?;
        let mut command = Command::new(java.home.join("bin").join(format!("java{EXE}")));
        if settings.java_memory_mb > 0 {
            command.arg(format!("-Xmx{}m", settings.java_memory_mb));
        }
        command.arg("-Dfile.encoding=UTF-8");
        Ok(command)
    }

    pub fn jadx(&self, settings: &Settings, input: &Path, output: &Path) -> Result<Command> {
        let path = self.path("jadx")?;
        let mut command = if is_jadx_jar(&path) {
            let mut command = self.java_command(settings, 11, "JADX")?;
            command.arg("-cp").arg(&path).arg("jadx.cli.JadxCLI");
            command
        } else {
            let mut command = Command::new(&path);
            if let Some(java) = self.java(11, false) {
                command.env("JAVA_HOME", &java.home);
            }
            command
        };
        command.args(["--show-bad-code", "--threads-count", &settings.threads().to_string()]);
        if settings.jadx_deobfuscate {
            command.arg("--deobf");
        }
        command.arg("--output-dir").arg(output).arg(input);
        Ok(command)
    }

    fn apktool(&self, settings: &Settings) -> Result<Command> {
        let path = self.path("apktool")?;
        if file_name(&path).ends_with(".jar") {
            let mut command = self.java_command(settings, 8, "Apktool")?;
            command.arg("-jar").arg(path);
            return Ok(command);
        }
        let mut command = Command::new(path);
        if let Some(java) = self.java(8, false) {
            command.env("JAVA_HOME", &java.home);
        }
        Ok(command)
    }

    pub fn apktool_decode(&self, settings: &Settings, input: &Path, output: &Path) -> Result<Command> {
        let mut command = self.apktool(settings)?;
        command.args(["d", "-f", "-o"]).arg(output).arg(input);
        Ok(command)
    }

    pub fn apktool_build(&self, settings: &Settings, folder: &Path, output: &Path) -> Result<Command> {
        let mut command = self.apktool(settings)?;
        command.args(["b", "-f", "-o"]).arg(output).arg(folder);
        Ok(command)
    }

    pub fn ilspy(&self, input: &Path, output: &Path) -> Result<Command> {
        let mut command = Command::new(self.path("ilspy")?);
        command.args(["-p", "-o"]).arg(output).arg(input);
        Ok(command)
    }

    /// `analyzeHeadless` com o JDK certo; os argumentos específicos ficam com quem chama.
    pub fn ghidra(&self, settings: &Settings) -> Result<Command> {
        let home = self.path("ghidra")?;
        let minimum = ghidra_java(&home);
        let java = self.java(minimum, true).ok_or_else(|| {
            AppError::new("Ghidra", format!("O Ghidra precisa do JDK {minimum} ou mais novo")).page("configuracoes")
        })?;
        let mut command = Command::new(home.join("support").join(format!("analyzeHeadless{SCRIPT}")));
        let mut path = vec![java.home.join("bin")];
        path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        command.env("JAVA_HOME", &java.home).env("JAVA_HOME_OVERRIDE", &java.home);
        if let Ok(path) = std::env::join_paths(path) {
            command.env("PATH", path);
        }
        if settings.java_memory_mb > 0 {
            command.env("GHIDRA_HEADLESS_MAXMEM", format!("{}M", settings.java_memory_mb));
        }
        Ok(command)
    }
}

fn ghidra_java(home: &Path) -> u32 {
    ghidra_property(home, "application.java.min").and_then(|v| v.parse().ok()).unwrap_or(21)
}

/// Evita que uma janela de terminal pisque na tela do Windows.
pub fn quiet(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sentinel-tools-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn acha_o_ghidra_por_qualquer_caminho_proximo() {
        let dir = temp("ghidra");
        let home = dir.join("ghidra_12.2_PUBLIC");
        let script = home.join("support").join(format!("analyzeHeadless{SCRIPT}"));
        touch(&script, "");
        touch(&home.join("Ghidra/application.properties"), "application.version=12.2\napplication.java.min=25\n");
        for path in [&dir, &home, &home.join("support"), &script] {
            assert_eq!(resolve("ghidra", path).as_ref(), Some(&home), "{}", path.display());
        }
        assert_eq!(ghidra_java(&home), 25);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn acha_o_jar_do_jadx_instalado_pela_interface_grafica() {
        let dir = temp("jadx");
        let jar = dir.join("jadx-gui/app/jadx-gui-1.5.7-all.jar");
        touch(&jar, "");
        assert_eq!(resolve("jadx", &dir.join("jadx-gui")), Some(jar.clone()));
        assert_eq!(version_in(&file_name(&jar)), "1.5.7");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prefere_o_jar_do_apktool_ao_lado_do_script() {
        let dir = temp("apktool");
        touch(&dir.join("apktool.bat"), "");
        touch(&dir.join("apktool_2.9.3.jar"), "");
        touch(&dir.join("apktool_3.0.3.jar"), "");
        assert_eq!(resolve("apktool", &dir.join("apktool.bat")), Some(dir.join("apktool_3.0.3.jar")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn escolhe_o_java_que_atende_a_ferramenta() {
        let java = |major, jdk| Java { home: PathBuf::from(format!("j{major}")), major, version: String::new(), jdk };
        let set = Toolset { javas: vec![java(25, false), java(21, true), java(8, true)], ..Toolset::default() };
        assert_eq!(set.java(21, true).unwrap().major, 21);
        assert_eq!(set.java(11, false).unwrap().major, 25);
        assert!(set.java(25, true).is_none());
    }

    #[test]
    fn caminho_manual_errado_explica_o_problema() {
        let mut settings = Settings::default();
        settings.paths.insert("ghidra".into(), "/nao/existe".into());
        let set = Toolset::detect(&settings);
        let status = set.statuses.iter().find(|s| s.id == "ghidra").unwrap();
        assert_eq!(status.state, "problema");
        assert!(set.path("ghidra").unwrap_err().hint.contains("Configurações"));
    }
}
