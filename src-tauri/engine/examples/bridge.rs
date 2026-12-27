//! Ponte de desenvolvimento: expõe o motor em http://127.0.0.1:5174 para a interface rodar no
//! navegador e nos testes, sem compilar a janela. Não faz parte do app instalado.
//!
//! cargo run -p sentinel-engine --example bridge [pasta-de-dados]

use sentinel_engine::Engine;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

const ORIGIN: &str = "http://127.0.0.1:5173";

fn main() {
    let dir = std::env::args().nth(1).map_or_else(|| std::env::temp_dir().join("sentinel-lab-dev"), Into::into);
    println!("Motor em http://127.0.0.1:5174 (dados em {})", dir.display());
    let engine = Engine::new(dir);
    let listener = TcpListener::bind("127.0.0.1:5174").expect("a porta 5174 já está em uso");
    for stream in listener.incoming().flatten() {
        let engine = engine.clone();
        std::thread::spawn(move || {
            let _ = serve(stream, &engine);
        });
    }
}

fn serve(mut stream: TcpStream, engine: &Arc<Engine>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first = String::new();
    reader.read_line(&mut first)?;
    let (mut length, mut origin) = (0_u64, String::new());
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            match name.to_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap_or(0),
                "origin" => origin = value.trim().into(),
                _ => {}
            }
        }
    }
    // Um site qualquer aberto no navegador não pode mandar comandos para o motor.
    let (status, body) = if origin != ORIGIN {
        ("403 Forbidden", Value::Null)
    } else if first.starts_with("POST") {
        let mut raw = Vec::new();
        reader.take(length.min(4 << 20)).read_to_end(&mut raw)?;
        let request: Value = serde_json::from_slice(&raw).unwrap_or_default();
        let command = request["command"].as_str().unwrap_or("");
        match engine.call(command, request["args"].clone()) {
            Ok(value) => ("200 OK", value),
            Err(error) => ("400 Bad Request", json!(error)),
        }
    } else {
        ("200 OK", Value::Null)
    };
    let body = body.to_string();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: {ORIGIN}\r\nAccess-Control-Allow-Headers: content-type\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}
