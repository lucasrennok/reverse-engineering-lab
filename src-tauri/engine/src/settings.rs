//! Preferências do app. Só entra aqui o que muda de verdade algum comportamento.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub theme: String,
    pub code_size: u32,
    pub reopen_last: bool,
    pub max_file_mb: u32,
    pub min_string: u32,
    /// Tempo máximo de cada ferramenta externa, em minutos.
    pub tool_minutes: u32,
    /// Núcleos usados pelas ferramentas; 0 deixa o app escolher metade.
    pub threads: u32,
    /// Memória das ferramentas Java em MB; 0 usa o padrão delas.
    pub java_memory_mb: u32,
    pub ghidra_functions: u32,
    pub jadx_deobfuscate: bool,
    /// Caminhos escolhidos à mão. Vazio significa detecção automática.
    pub paths: BTreeMap<String, String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            code_size: 13,
            reopen_last: true,
            max_file_mb: 512,
            min_string: 5,
            tool_minutes: 30,
            threads: 0,
            java_memory_mb: 0,
            ghidra_functions: 2000,
            jadx_deobfuscate: false,
            paths: BTreeMap::new(),
        }
    }
}

impl Settings {
    /// Mantém valores dentro de limites que o app suporta, mesmo se o arquivo for editado à mão.
    pub fn sanitized(mut self) -> Self {
        if !matches!(self.theme.as_str(), "dark" | "light" | "system") {
            self.theme = "dark".into();
        }
        self.code_size = self.code_size.clamp(10, 22);
        self.max_file_mb = self.max_file_mb.clamp(16, 4096);
        self.min_string = self.min_string.clamp(3, 32);
        self.tool_minutes = self.tool_minutes.clamp(1, 600);
        self.threads = self.threads.min(64);
        if self.java_memory_mb != 0 {
            self.java_memory_mb = self.java_memory_mb.clamp(512, 65_536);
        }
        self.ghidra_functions = self.ghidra_functions.clamp(1, 100_000);
        self.paths.retain(|_, path| !path.trim().is_empty());
        self
    }

    pub fn threads(&self) -> u32 {
        if self.threads > 0 {
            return self.threads;
        }
        let cores = std::thread::available_parallelism().map_or(2, usize::from) as u32;
        (cores / 2).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrige_valores_absurdos_e_completa_os_que_faltam() {
        let settings: Settings =
            serde_json::from_str(r#"{"theme":"rosa","minString":0,"paths":{"java":" "}}"#).unwrap();
        let settings = settings.sanitized();
        assert_eq!(settings.theme, "dark");
        assert_eq!(settings.min_string, 3);
        assert_eq!(settings.max_file_mb, 512);
        assert!(settings.paths.is_empty());
    }
}
