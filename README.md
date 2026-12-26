# Sentinel Lab

Workbench desktop local para triagem estática de executáveis. Interface React + TypeScript, shell Tauri 2 e núcleo Rust. Esta versão inicial reconhece extensão/magic bytes, calcula SHA-256 e extrai até 200 strings ASCII. Não descompila, não conclui que um arquivo é malware e não executa amostras.

A ausência de descompilação nesta versão descreve o estado atual do MVP, não uma mudança no objetivo. Desmontagem e pseudocódigo com Ghidra, e APK/DEX com JADX/Apktool, são partes centrais ainda pendentes da plataforma e estão registradas no roadmap e no relatório de auditoria.

## Plataformas

Alvo planejado: Windows (fluxo de sandbox futuro via WSL2), Linux e artefatos APK. A análise ELF está habilitada em nível básico. APK é formato de arquivo nesta versão, não um app Android nativo. macOS não é alvo.

## Executar

Requer Node.js 22+, Rust stable e dependências do Tauri 2 para o sistema operacional. Em Windows instale os pré-requisitos de build e WebView2 do Tauri. Em Linux instale as bibliotecas WebKitGTK/GTK exigidas pelo Tauri.

```sh
npm install
npm run dev
```

Para iniciar a janela desktop, instale `cargo-tauri` e execute `cargo tauri dev`. `npm run build` compila a interface. No Tauri, o seletor nativo passa o caminho local ao Rust, que lê em blocos de 64 KiB e limita a entrada a 64 MiB; isso evita cópias do arquivo em JSON e mantém memória de trabalho limitada. No navegador de desenvolvimento, o fallback lê o arquivo via File API e calcula SHA-256 localmente.

## Segurança e limites

- O app não envia amostras para serviços externos. A interface usa fontes locais e não carrega recursos remotos.
- Não execute amostras desconhecidas. A análise dinâmica está desativada e o botão de sandbox é informativo; não há isolamento WSL2/VM implementado nesta versão.
- SQLite, backup criptografado, descompiladores, análise de rede e regras de detecção de malware ainda não estão implementados.
- Resultados são triagem técnica, não laudo nem certificação de segurança.
- Workflows do GitHub Actions enviam o código ao GitHub quando executados. O app local não depende deles.

## Qualidade

Comandos: `npm test`, `npm run test:coverage`, `npm run lint`, `npm run format:check`. Workflows incluem lint/build/testes/cobertura, Rust, Clippy, cargo-audit, cargo-deny, Gitleaks, CodeQL e dependency review. OWASP ZAP/k6 só fazem sentido quando existir serviço HTTP; o app desktop não expõe um por padrão. Conventional Commits e lint-staged estão integrados aos hooks locais quando Git estiver configurado. O app não cria, commita nem publica um repositório automaticamente.

Consulte [docs/ROADMAP.md](docs/ROADMAP.md) e [SECURITY.md](SECURITY.md).
