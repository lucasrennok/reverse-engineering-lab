# Auditoria do marco atual

## Resultado executivo

O projeto nesta pasta é um MVP de inspeção inicial, não a plataforma completa descrita no escopo. As abas agora exibem telas e estados próprios; a navegação não representa a implementação dos módulos avançados. A aba “Descompilação” ainda não descompila. O relatório de cobertura mede somente o código existente e testado; não mede recursos ainda não implementados.

## Testes frontend

Última execução: 26 testes Vitest passaram. Cobertura medida com V8:

| Métrica    | Resultado | Meta configurada |
| ---------- | --------: | ---------------: |
| Statements |    98,78% |              90% |
| Branches   |    96,25% |              90% |
| Functions  |      100% |              90% |
| Lines      |      100% |              90% |

Os testes exercitam telas de navegação, aviso dispensável, seletor nativo e fallback de navegador, cancelamento/erro do seletor, exportação JSON em memória, limite de tamanho e identificação de formato. Isso não cobre Ghidra/JADX, análise dinâmica, persistência ou integração real com Windows/Android/Linux porque esses módulos ainda não existem.

## Build e qualidade

- `npm run build`: passou (bundle JavaScript 172,87 kB; gzip 53,97 kB).
- `npm run lint`: passou.
- `npm run format:check`: passou.
- `npm audit --audit-level=high`: zero vulnerabilidades reportadas no conjunto npm.
- `cargo fmt --all -- --check`: passou no Docker oficial `rust:1-bookworm`.
- `cargo test --locked`: 9 testes passaram no Docker com dependências GTK/WebKit do Tauri.
- `cargo clippy --locked --all-targets --all-features -- -D warnings`: passou.
- Não foi executado DAST, cargo-mutants, chaos testing, benchmark ou profiling.

## Memória e complexidade

No desktop, o seletor Tauri passa o caminho local ao comando Rust. O backend lê em blocos de 64 KiB, calcula o hash e extrai até 200 strings de no máximo 4096 bytes. Para arquivo de tamanho `n`, tempo é O(n) e memória auxiliar é limitada a aproximadamente 64 KiB de leitura + até 800 KiB de strings + estruturas fixas. Há limite de 64 MiB por amostra.

No fallback do navegador, a File API e o IPC JSON ainda materializam/codificam os bytes e têm pico de memória O(n), além de trabalho extra pela conversão a array. O fallback é para desenvolvimento; arquivos maiores devem ser analisados pela janela Tauri.

Não há benchmark representativo nem medição de latência/CPU ainda, portanto não há alegação de throughput. O leitor streaming não testa parser PE/ELF completo e não extrai imports ou grafo de chamadas.

## Funcionalidades pendentes do escopo

- Ghidra: disassembly, pseudocódigo, funções e grafo de chamadas para PE/ELF.
- JADX/Apktool: APK/DEX, Manifest/permissões, recursos, Smali, rebuild e assinatura de APK modificado.
- Edição/patching e comparação com original.
- SQLite, histórico, cache por hash, backup autenticado/criptografado e restauração.
- Ferramentas de análise de malware, YARA e indicadores.
- Análise dinâmica isolada por VM/emulador; WSL2/Docker sozinhos não são tratados como fronteira suficiente.
- Captura/importação de rede, PCAP e integração TShark.
- Scanner de segurança para dependências, segredos, permissões e fraquezas dos aplicativos analisados.
- DAST, testes de mutação, caos, benchmarks, SBOM e builds assinados.
- Testes do núcleo Rust e end-to-end na janela Tauri/Windows/Android.

## Ambiente

Docker Desktop responde e executa container Linux. WSL2 `--status` informou versão 2 e distribuição padrão `docker-desktop`; `wsl -l -v` retornou acesso negado. No Windows foram encontrados Java 17 e GNU `objdump`; Ghidra, JADX e Apktool não estão no PATH e não foram localizados na pasta padrão Program Files.
