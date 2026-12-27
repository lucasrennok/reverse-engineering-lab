# Sentinel Lab

Workbench desktop local para triagem e engenharia reversa. Interface React + TypeScript, shell Tauri 2 e núcleo Rust. Uma amostra ativa e seus resultados são compartilhados entre as telas e preservados localmente ao fechar o app. Inclui triagem estática básica, indicadores textuais, regras heurísticas, pseudocódigo PE/ELF via Ghidra Headless e decodificação APK via JADX/Apktool quando as ferramentas estão disponíveis. Não é um antivírus e não executa amostras.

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

Quando `JADX_HOME` aponta para o instalador GUI do JADX, o app executa `jadx.cli.JadxCLI` pelo JAR incluído e usa `JAVA_HOME`/`PATH` para localizar Java. A janela GUI não precisa ser aberta. Os mesmos quatro caminhos podem ser preenchidos em **Configurações**; o app os passa diretamente às ferramentas, sem precisar iniciar o Sentinel Lab a partir de um terminal com variáveis de ambiente.

A aba **Descompilação** reutiliza a amostra ativa: Ghidra exporta pseudocódigo de até 50 funções para PE/ELF; JADX exporta fontes Java/recursos de APK; Apktool exporta Manifest, recursos e Smali. A análise do Ghidra limita a fase automática a 120 segundos e cada função a cinco segundos; cada processo tem um teto de 11 minutos. Os resultados APK ficam numa pasta local persistente, cujo caminho e lista de arquivos aparecem no app. A aba **Rede** extrai URLs/domínios/IPs das strings existentes e não captura tráfego. **Ameaças** aplica algumas heurísticas textuais e informa a evidência; isso não substitui antivírus. O relatório agrega os resultados da amostra ativa e pode ser exportado em JSON. A entrada continua limitada a 64 MiB e a saída Android a 10.000 arquivos/256 MiB. A reconstrução não recupera o código-fonte original e o pseudocódigo pode ser incompleto.

## Segurança e limites

- O app não envia amostras para serviços externos. A interface usa fontes locais e não carrega recursos remotos.
- Não execute amostras desconhecidas. A análise dinâmica continua desativada; não há isolamento WSL2/VM implementado.
- A amostra ativa, as saídas de ferramentas, as configurações e os logs são guardados no armazenamento local do app. **Configurações → Limpar histórico** remove a amostra guardada, os logs e as pastas de saída decodificadas; não apaga os arquivos originais.
- SQLite, backup criptografado, patching/rebuild/assinatura, captura/importação PCAP, bandeja do Windows e inicialização com Windows ainda não estão implementados.
- Resultados são triagem técnica, não laudo nem certificação de segurança.
- Workflows do GitHub Actions enviam o código ao GitHub quando executados. O app local não depende deles.

## Qualidade

Comandos: `npm test`, `npm run test:coverage`, `npm run lint`, `npm run format:check`. Workflows incluem lint/build/testes/cobertura, Rust, Clippy, cargo-audit, cargo-deny, Gitleaks, CodeQL e dependency review. OWASP ZAP/k6 só fazem sentido quando existir serviço HTTP; o app desktop não expõe um por padrão. Conventional Commits e lint-staged estão integrados aos hooks locais quando Git estiver configurado. O app não cria, commita nem publica um repositório automaticamente.

Consulte [docs/ROADMAP.md](docs/ROADMAP.md), [docs/QA-REPORT.md](docs/QA-REPORT.md) e [SECURITY.md](SECURITY.md).
