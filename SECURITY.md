# Segurança

## O que o app garante

- Nenhuma amostra é executada. O motor só lê bytes; Ghidra, JADX, Apktool e ILSpy fazem análise estática.
- O arquivo original nunca é alterado. Alterações ficam na pasta de dados e saem apenas como cópia, com outro nome.
- Nada é enviado pela internet. A política de conteúdo da janela bloqueia conexões externas.
- Leituras da amostra têm verificação de limite, e uma falha interna vira um erro na página Erros em vez de fechar o app.
- Itens de ZIP têm limite de tamanho ao serem extraídos, e nomes de dentro do pacote não conseguem gravar fora da pasta de dados.
- Ferramentas têm tempo limite e são encerradas junto com seus processos filhos ao cancelar ou fechar o app.

## O que ele não garante

- Ferramentas externas têm suas próprias falhas. Mantenha-as atualizadas.
- Itens abertos de dentro de um APK e saídas das ferramentas ficam em disco e podem ser detectados pelo antivírus.
- Para rodar amostras suspeitas, siga [estas recomendações](README.md#executar-uma-amostra-com-segurança).
- Os botões de IA só copiam texto. O que você cola em outro serviço sai do controle do app.
- A chave que assina APKs remontados (`chave-de-teste.key`, na pasta de dados) serve só para testes. Não a use para publicar.
- `npm run bridge` abre o motor em `127.0.0.1` só para desenvolvimento e aceita pedidos apenas da interface local. Não deixe rodando.

## Relatar uma falha

Use **Security > Report a vulnerability** no GitHub. Não anexe amostras maliciosas.
