# Modelo de segurança

## Escopo atual

O app não executa artefatos nem realiza comunicação de rede por conta própria. A inspeção limita-se a hash SHA-256, strings ASCII e identificação básica de tipo. Não trate os resultados como laudo.

## Controles atuais

- O comando de desktop lê em blocos de 64 KiB e limita arquivo a 64 MiB, inclusive durante leitura concorrente do arquivo.
- CSP restringe a janela Tauri; sem permissão genérica de filesystem no shell.
- Workflows declaram permissões mínimas, exceto publicação SARIF do CodeQL.
- Não inclua amostras, credenciais ou relatórios sensíveis em issues/CI.

## Controles necessários antes de análise dinâmica

VM descartável sem rede por padrão, snapshots, usuário não privilegiado, limites de CPU/RAM/tempo, diretórios de entrada/saída controlados e descarte verificável. Para arquivos APK, endurecer parser ZIP contra zip bombs e path traversal. Backups ainda não existem: implementar criptografia autenticada com chave protegida pelo SO, versionamento e teste de restauração antes de armazenar dados sensíveis.

Reporte vulnerabilidades privadamente ao mantenedor. Não inclua amostras maliciosas no relatório.
