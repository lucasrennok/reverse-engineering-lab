# Auditoria do marco atual

## Resultado executivo

O projeto nesta pasta é um MVP de inspeção inicial, não a plataforma completa descrita no escopo. As abas exibem telas e estados próprios. O adaptador Ghidra Headless para PE/ELF foi adicionado, mas depende do Ghidra/JDK instalado e não foi validado end-to-end neste computador. JADX/Apktool e demais módulos continuam pendentes. O relatório de cobertura mede somente o código existente e testado; não mede recursos ainda não implementados.

## Testes frontend

Última execução: 28 testes Vitest passaram. Cobertura medida com V8:

| Métrica    | Resultado | Meta configurada |
| ---------- | --------: | ---------------: |
| Statements |    97,93% |              90% |
| Branches   |    93,33% |              90% |
| Functions  |      100% |              90% |
| Lines      |    98,90% |              90% |

Os testes exercitam telas de navegação, chamada simulada da ponte Ghidra, aviso dispensável, seletor nativo e fallback de navegador, cancelamento/erro do seletor, exportação JSON em memória e limites. A ponte Ghidra real não foi exercitada porque Ghidra não está instalado. Também não há cobertura de JADX/Apktool, análise dinâmica, persistência ou integração real Android.

## Build e qualidade

- `npm run build`: passou (bundle JavaScript 174,48 kB; gzip 54,30 kB).
- `npm run lint`: passou.
- `npm run format:check`: passou.
- `npm audit --audit-level=high`: zero vulnerabilidades reportadas no conjunto npm.
- `cargo fmt --all -- --check`: passou no Docker oficial `rust:1-bookworm`.
- `cargo test --locked`: 11 testes passaram no Docker com dependências GTK/WebKit do Tauri.
- `cargo clippy --locked --all-targets --all-features -- -D warnings`: passou.
- Não foi executado DAST, cargo-mutants, chaos testing, benchmark ou profiling.

## Memória e complexidade

No desktop, o seletor Tauri passa o caminho local ao comando Rust. O backend lê em blocos de 64 KiB, calcula o hash e extrai até 200 strings de no máximo 4096 bytes. Para arquivo de tamanho `n`, tempo é O(n) e memória auxiliar é limitada a aproximadamente 64 KiB de leitura + até 800 KiB de strings + estruturas fixas. Há limite de 64 MiB por amostra.

No fallback do navegador, a File API e o IPC JSON ainda materializam/codificam os bytes e têm pico de memória O(n), além de trabalho extra pela conversão a array. O fallback é para desenvolvimento; arquivos maiores devem ser analisados pela janela Tauri.

Não há benchmark representativo nem medição de latência/CPU ainda, portanto não há alegação de throughput. O leitor streaming não testa parser PE/ELF completo e não extrai imports ou grafo de chamadas.

## Funcionalidades pendentes do escopo

- Ghidra: validar com instalação real, adicionar visualização navegável de disassembly e funções; grafo de chamadas para PE/ELF.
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

Docker Desktop responde e executa container Linux. WSL2 `--status` informou versão 2 e distribuição padrão `docker-desktop`; `wsl -l -v` retornou acesso negado. No Windows foram encontrados Java 17 e GNU `objdump`; Ghidra, JADX e Apktool não estão no PATH e não foram localizados nas pastas comuns. Ghidra 12.2 requer JDK 25, então o Java 17 disponível não basta para validar essa integração.
