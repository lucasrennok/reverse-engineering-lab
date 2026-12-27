# Sentinel Lab

Workbench desktop local para triagem e engenharia reversa. Interface React + TypeScript, shell Tauri 2 e núcleo Rust. Inclui triagem básica, pseudocódigo PE/ELF via Ghidra Headless e decodificação de APK via JADX/Apktool quando essas ferramentas externas estão instaladas. Não conclui que um arquivo é malware e não executa amostras.

As ferramentas externas não estão embutidas. A integração Ghidra/JADX/Apktool precisa de instalação e configuração local, descritas abaixo. Reconstrução/patching, assinatura de APK e análise dinâmica continuam pendentes.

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
| [JADX](https://github.com/skylot/jadx/releases)                     | Fontes Java e recursos de APK/DEX                | O bundle de Windows contém o CLI; requer Java 11+ se o bundle não incluir JRE. Configure `JADX_HOME`.                              |
| [Apktool](https://apktool.org/docs/install/)                        | Manifest, recursos e Smali de APK                | No Windows, instale `apktool.bat` e `apktool.jar` juntos conforme o guia. Requer Java 8+. Configure `APKTOOL_PATH` para o wrapper. |
| [Eclipse Temurin JDK](https://adoptium.net/temurin/releases/)       | Java para executar as ferramentas                | Para Ghidra 12.2, selecione JDK 25 x64. O Java 17 detectado anteriormente nesta máquina não atende esse requisito.                 |

Configure os caminhos no PowerShell antes de iniciar o app. `JAVA_HOME` aponta para a pasta do JDK acima de `bin`; `JADX_HOME` pode apontar para a instalação GUI do JADX, que inclui o JAR CLI em `app`; `APKTOOL_PATH` aceita o wrapper `.bat` ou a pasta que o contém:

```powershell
$env:JAVA_HOME = 'C:\Users\Lucas\AppData\Local\Programs\Eclipse Adoptium\jdk-25.0.5.10002-hotspot'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
$env:GHIDRA_HOME = 'D:\ghidra_12.2_PUBLIC'
$env:JADX_HOME = 'C:\Program Files\jadx-gui'
$env:APKTOOL_PATH = 'D:\apktool\apktool.bat'
cargo tauri dev
```

Quando `JADX_HOME` aponta para o instalador GUI do JADX, o app executa `jadx.cli.JadxCLI` pelo JAR incluído e usa `JAVA_HOME`/`PATH` para localizar Java. A janela GUI não precisa ser aberta.

A aba **Descompilação** tem ações separadas: Ghidra exporta pseudocódigo de até 100 funções para PE/ELF; JADX exporta fontes Java/recursos de APK; Apktool exporta Manifest, recursos e Smali. Os resultados APK ficam numa pasta local persistente, cujo caminho e lista de arquivos aparecem no app. As ferramentas recebem o caminho do arquivo selecionado e não enviam amostras a serviços externos. Cada processo tem limite de 11 minutos; saída Android tem limite de 10.000 arquivos/256 MiB. A entrada é limitada a 64 MiB. A reconstrução não recupera o código-fonte original e o pseudocódigo pode ser incompleto.

## Segurança e limites

- O app não envia amostras para serviços externos. A interface usa fontes locais e não carrega recursos remotos.
- Não execute amostras desconhecidas. A análise dinâmica está desativada e o botão de sandbox é informativo; não há isolamento WSL2/VM implementado nesta versão.
- SQLite, backup criptografado, patching/rebuild/assinatura, análise de rede e regras de detecção de malware ainda não estão implementados.
- Resultados são triagem técnica, não laudo nem certificação de segurança.
- Workflows do GitHub Actions enviam o código ao GitHub quando executados. O app local não depende deles.

## Qualidade

Comandos: `npm test`, `npm run test:coverage`, `npm run lint`, `npm run format:check`. Workflows incluem lint/build/testes/cobertura, Rust, Clippy, cargo-audit, cargo-deny, Gitleaks, CodeQL e dependency review. OWASP ZAP/k6 só fazem sentido quando existir serviço HTTP; o app desktop não expõe um por padrão. Conventional Commits e lint-staged estão integrados aos hooks locais quando Git estiver configurado. O app não cria, commita nem publica um repositório automaticamente.

Consulte [docs/ROADMAP.md](docs/ROADMAP.md), [docs/QA-REPORT.md](docs/QA-REPORT.md) e [SECURITY.md](SECURITY.md).
