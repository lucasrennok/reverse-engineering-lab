# Sentinel Lab

Workbench desktop local para triagem estática de executáveis. Interface React + TypeScript, shell Tauri 2 e núcleo Rust. Esta versão inicial reconhece extensão/magic bytes, calcula SHA-256 e extrai até 200 strings ASCII. Não descompila, não conclui que um arquivo é malware e não executa amostras.

A ausência de descompilação nesta versão descreve o estado atual do MVP, não uma mudança no objetivo. Desmontagem e pseudocódigo com Ghidra, e APK/DEX com JADX/Apktool, são partes centrais ainda pendentes da plataforma e estão registradas no roadmap e no relatório de auditoria.

## Plataformas

Alvo planejado: Windows (fluxo de sandbox futuro via WSL2), Linux e artefatos APK. A análise ELF está habilitada em nível básico. APK é formato de arquivo nesta versão, não um app Android nativo. macOS não é alvo.

## Executar

Requisitos básicos: [Node.js 22+](https://nodejs.org/en/download), [Rust stable](https://rustup.rs/) e, para a janela desktop, as dependências de build do Tauri. No Windows instale [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) e [WebView2](https://developer.microsoft.com/en-us/microsoft-edge/webview2/). A CLI do Tauri é instalada separadamente pelo Cargo.

```sh
npm ci
npm run dev
```

`npm run dev` abre a interface no navegador; `npm run build` compila o frontend. Para a janela desktop:

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cd C:\Users\Lucas\Desktop\sentinel-lab
cargo install tauri-cli --version "^2.0.0" --locked
cargo tauri dev
```

No Tauri, o seletor nativo passa o caminho local ao Rust, que lê em blocos de 64 KiB e limita a entrada a 64 MiB. No navegador, o fallback lê o arquivo via File API e calcula SHA-256 localmente.

## Ferramentas de engenharia reversa

As ferramentas são instaladas separadamente; o Sentinel Lab não as inclui no repositório.

| Ferramenta                                                          | Uso no app                                       | Download e requisito                                                                                                               |
| ------------------------------------------------------------------- | ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------- |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) | Descompilação local de PE/ELF pelo modo Headless | A versão 12.2 requer JDK 25 de 64 bits. A integração procura `support/analyzeHeadless` dentro de `GHIDRA_HOME`.                    |
| [JADX](https://github.com/skylot/jadx/releases)                     | Java e recursos de APK/DEX                       | O bundle de Windows contém o CLI; requer Java 11+ se o bundle não incluir JRE. A integração Android ainda está em desenvolvimento. |
| [Apktool](https://apktool.org/docs/install/)                        | Manifest, recursos e Smali de APK                | No Windows, instale o wrapper e o JAR seguindo o guia oficial. Requer Java 8+. A integração Android ainda está em desenvolvimento. |
| [Eclipse Temurin JDK](https://adoptium.net/temurin/releases/)       | Java para executar as ferramentas                | Para Ghidra 12.2, selecione JDK 25 x64. O Java 17 detectado anteriormente nesta máquina não atende esse requisito.                 |

Para habilitar Ghidra no PowerShell, extraia o pacote e aponte `GHIDRA_HOME` para a pasta extraída antes de iniciar o app:

```powershell
$env:GHIDRA_HOME = 'C:\Tools\ghidra_12.2_PUBLIC'
cargo tauri dev
```

A integração Ghidra recebe PE/ELF selecionado pelo usuário, executa análise headless sem executar a amostra e limita a duração a 11 minutos e a saída a 1 MiB. Ela exporta pseudocódigo de até 100 funções. APK/DEX ainda não chama JADX/Apktool; a aba deixa esse estado explícito. Os resultados não recuperam o código-fonte original e podem ser incompletos.

## Segurança e limites

- O app não envia amostras para serviços externos. A interface usa fontes locais e não carrega recursos remotos.
- Não execute amostras desconhecidas. A análise dinâmica está desativada e o botão de sandbox é informativo; não há isolamento WSL2/VM implementado nesta versão.
- SQLite, backup criptografado, integração JADX/Apktool, análise de rede e regras de detecção de malware ainda não estão implementados.
- Resultados são triagem técnica, não laudo nem certificação de segurança.
- Workflows do GitHub Actions enviam o código ao GitHub quando executados. O app local não depende deles.

## Qualidade

Comandos: `npm test`, `npm run test:coverage`, `npm run lint`, `npm run format:check`. Workflows incluem lint/build/testes/cobertura, Rust, Clippy, cargo-audit, cargo-deny, Gitleaks, CodeQL e dependency review. OWASP ZAP/k6 só fazem sentido quando existir serviço HTTP; o app desktop não expõe um por padrão. Conventional Commits e lint-staged estão integrados aos hooks locais quando Git estiver configurado. O app não cria, commita nem publica um repositório automaticamente.

Consulte [docs/ROADMAP.md](docs/ROADMAP.md), [docs/QA-REPORT.md](docs/QA-REPORT.md) e [SECURITY.md](SECURITY.md).
