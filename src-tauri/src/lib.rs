//! Janela do app. Toda a lógica fica no crate `sentinel-engine`; aqui só se passa o recado.

use sentinel_engine::{error::AppError, Engine};
use serde_json::Value;
use std::sync::Arc;
use tauri::{Manager, RunEvent, State};

#[tauri::command]
async fn engine(state: State<'_, Arc<Engine>>, command: String, args: Value) -> Result<Value, AppError> {
    let engine = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || engine.call(&command, args))
        .await
        .map_err(|error| AppError::new("App", "A tarefa interna foi interrompida").detail(error))?
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            app.manage(Engine::new(app.path().app_local_data_dir()?));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![engine])
        .build(tauri::generate_context!())
        .expect("não foi possível abrir a janela do Sentinel Lab")
        .run(|app, event| {
            // Sem isto, um Ghidra em andamento continuaria rodando depois de fechar o app.
            if let RunEvent::Exit = event {
                app.state::<Arc<Engine>>().shutdown();
            }
        });
}
