//! Erros que a interface consegue explicar: o que houve, por quê e o que fazer.

use serde::{Deserialize, Serialize};

pub type Result<T> = std::result::Result<T, AppError>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppError {
    /// Área do app em que o erro aconteceu (ex.: "Ghidra", "Abrir arquivo").
    pub area: String,
    pub message: String,
    /// Texto técnico completo: saída da ferramenta, erro do sistema etc.
    pub detail: String,
    /// O que a pessoa pode fazer para resolver.
    pub hint: String,
    /// Página da interface que ajuda a resolver ("configuracoes", por exemplo).
    pub page: String,
}

impl AppError {
    pub fn new(area: &str, message: impl Into<String>) -> Self {
        Self { area: area.into(), message: message.into(), ..Self::default() }
    }

    pub fn detail(mut self, detail: impl ToString) -> Self {
        self.detail = detail.to_string();
        self
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    pub fn page(mut self, page: &str) -> Self {
        self.page = page.into();
        self
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.area, self.message)?;
        if !self.detail.is_empty() {
            write!(f, " ({})", self.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for AppError {}
