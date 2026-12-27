# Auditoria do marco atual

## Resultado executivo

O Sentinel Lab continua sendo um MVP, mas agora usa uma amostra ativa compartilhada por todas as telas, preserva dados locais da sessão, permite configurar os caminhos de Java/Ghidra/JADX/Apktool na UI, mostra logs e erros completos, e oferece exportação JSON. A interface foi ampliada para melhorar a legibilidade. Isso não completa a plataforma de engenharia reversa pedida: sandbox dinâmico, PCAP, patch/rebuild/assinatura, persistência SQLite e tray/autostart do Windows seguem pendentes.

## Testes frontend

Última execução: 35 testes Vitest passaram. Cobertura V8:

| Métrica    | Resultado | Meta configurada |
| ---------- | --------: | ---------------: |
| Statements |    92,54% |              90% |
| Branches   |    91,32% |              90% |
| Functions  |    96,38% |              90% |
| Lines      |    94,09% |              90% |

Os testes exercitam a seleção e persistência de amostra, navegação, reaproveitamento de caminho em Ghidra/JADX/Apktool, erros, relatórios, configurações, tema, notificações, logs e limpeza de dados do app.

## Build e qualidade

- `npm run build`: passou (bundle JavaScript 181,06 kB; gzip 57,22 kB).
- `npm test`: 35 passaram.
- `npm run test:coverage`: passou com as quatro métricas acima de 90%.
- `npm run lint`: passou.
- `npm run format:check`: passou.
- `cargo fmt --all -- --check`: passou.
- `cargo test --locked`: 13 testes Rust passaram.
- `cargo clippy --locked --all-targets --all-features -- -D warnings`: passou.
- Smoke test real do Ghidra 12.2 Headless + JDK 25 no `C:\Windows\System32\where.exe`: processo terminou com código 0 e exportou 103.859 bytes de pseudocódigo.
- Smoke test real do wrapper Apktool 3.0.3 com o JDK instalado: `apktool.bat --version` terminou com código 0.
- O JAR da instalação JADX-GUI foi identificado como CLI 1.5.7 anteriormente; nenhum APK de usuário foi fornecido para descompilação end-to-end.
- Não foi concluída análise end-to-end do APK de usuário. Uma tentativa de analisar um executável Rust de 13,7 MiB pelo Ghidra foi interrompida por duração excessiva; foram reduzidos os tempos máximos de análise e decompilação por função.

## Memória, tempo e limites

No desktop, o analisador estático lê em blocos de 64 KiB, calcula SHA-256 e extrai até 200 strings de no máximo 4096 bytes. Para arquivo de tamanho `n`, tempo é O(n); a memória auxiliar fica limitada a aproximadamente 64 KiB de leitura mais até 800 KiB de strings e estruturas fixas. A entrada é limitada a 64 MiB.

No fallback do navegador, a File API e o IPC JSON materializam e codificam os bytes, então o pico de memória é O(n). Para análise normal de executáveis e APKs, use a janela Tauri.

O Ghidra limita a análise automática por arquivo a 120 segundos, a descompilação de cada função a cinco segundos, a saída a 1 MiB e o processo a 11 minutos. Android limita a saída a 10.000 arquivos e 256 MiB. Ainda não há benchmark representativo, profiling ou validação com executáveis grandes.

## Funcionalidades pendentes

- Rodar JADX e Apktool contra APKs de teste autorizados, comparar diretórios gerados e cobrir formatos Android reais.
- Armazenamento SQLite, histórico consultável, cache por hash e backup criptografado.
- Importação PCAP e captura TShark; a tela Rede atual só extrai URLs/domínios/IPs das strings da amostra ativa.
- Regras YARA e catálogo maior de indicadores; a tela Ameaças atual tem heurísticas textuais simples e pode ter falsos positivos/negativos.
- Execução dinâmica numa VM descartável com rede isolada, snapshots e limpeza verificável. WSL2/Docker sozinhos não são tratados como fronteira suficiente.
- Patching, comparação binária, rebuild e assinatura de APK.
- Abrir com o Windows, bandeja do sistema e comportamento de fechar/minimizar.
- Testes de fuzzing, mutação, caos, profiling, benchmarks, SBOM e builds assinados.

## Ambiente

Foi possível executar Ghidra 12.2 e Apktool 3.0.3 nesta máquina usando JDK 25. A integração de JADX foi validada em CLI como versão 1.5.7, mas ainda não foi rodada contra um APK real. O smoke test Ghidra usou um executável pequeno do Windows; o teste de um PE Rust grande demorou além do orçamento disponível e foi interrompido.
