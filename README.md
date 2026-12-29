# Sentinel Lab

[![Testes](https://github.com/lucasrennok/reverse-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/lucasrennok/reverse-engineering-lab/actions/workflows/ci.yml) [![Versão](https://img.shields.io/github/v/release/lucasrennok/reverse-engineering-lab?label=vers%C3%A3o)](https://github.com/lucasrennok/reverse-engineering-lab/releases/latest)

Laboratório local de engenharia reversa: abra um EXE, DLL, ELF, APK, DEX ou JAR, siga as pistas até o código e guarde o que descobriu. Funciona sem internet e nunca executa a amostra.

A ideia central é que tudo leva a tudo. Um sinal leva à importação, a importação leva à função que a chama, a função mostra os textos que usa, e o texto mostra quem mais o usa. Nomes e comentários que você cria aparecem em todas as telas, no pseudocódigo e no relatório.

![Página Código: assembly à esquerda e o C recuperado pelo Ghidra à direita](docs/imagens/codigo.png)

## Baixar

**[Baixar o instalador para Windows](https://github.com/lucasrennok/reverse-engineering-lab/releases/latest/download/Sentinel-Lab-instalador.exe)** (Windows 10 e 11, 64 bits). As versões anteriores e o que mudou em cada uma estão em [Releases](https://github.com/lucasrennok/reverse-engineering-lab/releases).

O instalador ainda não tem assinatura digital, então o Windows pode avisar que não reconhece o app. Cada versão é montada pelo próprio GitHub a partir deste código e traz um `SHA256SUMS.txt` para conferir o arquivo.

## Exemplo: achando a senha de um programa

O alvo é o [crackme.c](docs/exemplo/crackme.c), um programa de treino compilado sem os nomes das funções.

**1. O Resumo diz por onde começar.** É um programa de terminal em C que verifica se há um depurador e cita a chave de inicialização automática do Windows.

![Página Resumo com a identificação, as proteções e os sinais encontrados](docs/imagens/resumo.png)

**2. Em Textos, `senha-secreta` chama a atenção.** À direita aparecem as funções que usam esse texto. Um clique leva até lá.

![Página Textos com o texto senha-secreta selecionado e as funções que o usam](docs/imagens/textos.png)

**3. O gráfico mostra a decisão.** O programa compara o argumento com o texto usando `strcmp`. Se for igual, segue para "Acesso liberado". A senha é `senha-secreta`. Já com um nome no lugar de `sub_140001070`, a função fica fácil de achar depois.

![Gráfico de fluxo da função principal, com a comparação da senha](docs/imagens/grafico.png)

**4. Saiu uma versão nova?** Comparar mostra o que mudou: a função passou a exigir pelo menos oito letras e a senha agora é `senha-nova-2`. Os nomes e comentários podem ser levados para ela.

![Página Comparar com as diferenças entre duas versões, instrução por instrução](docs/imagens/comparar.png)

### Outros exemplos

**APK:** o bytecode de um método ao lado do Java recuperado pelo JADX. **Editar no Smali** muda o app e remonta o APK.

![Método onCreate de um APK em bytecode e em Java](docs/imagens/apk.png)

**Pasta inteira:** cada arquivo com o tipo, os sinais e as regras YARA que bateram.

![Página Analisar pasta com oito arquivos e uma regra que bateu em dois](docs/imagens/pasta.png)

## O que dá para fazer

| Página             | Para quê                                                                                                                            |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| **Resumo**         | Identificação, hashes, proteções, seções, com o que foi feito e sinais que merecem atenção, com evidência                           |
| **Código**         | Funções com assembly (x86, x64, ARM64, ARM) ou bytecode Android, em lista ou gráfico de fluxo, lado a lado com C ou Java recuperado |
| **Textos**         | Strings ASCII, UTF-8 e UTF-16 separadas por tipo (URL, IP, registro, segredo...) e as funções que as usam                           |
| **Importações**    | APIs do Windows, do Linux ou do Android e quem chama cada uma                                                                       |
| **Pacote**         | Manifesto, permissões e componentes do APK; abre um `.so` ou `.dex` de dentro como nova amostra                                     |
| **Bytes**          | Hexadecimal com busca, edição e exportação de uma cópia alterada                                                                    |
| **Comparar**       | Duas versões de um programa: funções que mudaram, instrução por instrução, textos, importações e arquivos                           |
| **Alterações**     | Tudo o que você mudou no executável ou no APK, com antes e depois, para desfazer item por item                                      |
| **Relatório**      | Anotações e exportação em HTML, Markdown ou JSON                                                                                    |
| **Regras**         | Editor de regras YARA com modelos, guia, conferência de erros e teste na amostra                                                    |
| **Analisar pasta** | Todos os arquivos de uma pasta de uma vez, com os sinais e as regras YARA que bateram em cada um                                    |
| **Tarefas**        | Andamento, saída ao vivo e cancelamento das ferramentas externas                                                                    |
| **Erros**          | O que falhou, a saída técnica completa e como resolver                                                                              |

A faixa no topo é o arquivo inteiro, do primeiro ao último byte: a cor diz o que há em cada trecho, a altura é a entropia e o vermelho indica conteúdo compactado ou cifrado. Clique nela para ir até lá.

### Análise completa

O botão **Análise completa**, no Resumo, roda em sequência as ferramentas que servem para o arquivo e ainda não foram usadas: JADX e Apktool em APK, Ghidra em EXE e ELF, ILSpy em .NET. Se uma falhar, as outras continuam.

### Analisar uma pasta

**Analisar pasta** identifica cada arquivo, procura sinais e passa as suas regras YARA em todos, sem executar nada. Para testar uma regra, use uma pasta só com programas confiáveis: se ela bater em algum, está aberta demais. O limite é de 5.000 arquivos por vez.

### Continuar o trabalho em outra versão

Em **Comparar**, o app oferece levar nomes, comentários e marcações para a outra versão. Só vão os itens de funções com correspondência segura, e o que já existe no destino não muda.

### Dar nome às funções

Em **Código > Sugerir nomes**, o app propõe nomes para as funções que não têm um, a partir dos textos e das APIs que elas usam, e mostra o motivo de cada um. Nada muda até você aceitar, e uma sugestão recusada não volta.

### Programas em Python (PyInstaller)

O app reconhece executáveis feitos com o PyInstaller e separa os módulos sem ferramenta externa e sem executar nada. O executável não guarda o código-fonte, só as instruções compiladas: é isso que aparece, agrupado pela linha original, para Python 3.8 a 3.14. O botão **Copiar para a IA reescrever em Python** monta o pedido para recuperar um código parecido com o original. A pasta `pyc` tem os módulos prontos para um descompilador. Módulos cifrados pelo autor não são lidos.

### Modificar um programa

**APK:** extraia com o Apktool na página Código, abra um método e clique em **Editar no Smali** (ou edite um XML). Depois, **Remontar APK** e **Salvar APK**. O app já alinha e assina com uma chave de teste criada no seu computador, para Android 7 ou mais novo. O app original precisa ser desinstalado antes, porque a assinatura é outra.

**EXE, DLL e ELF:** não há como recompilar o C recuperado pelo Ghidra. A alteração é feita direto no arquivo: anular uma instrução ou inverter um salto na página Código, **Trocar texto** na página Textos ou editar bytes. Depois, **Salvar cópia alterada**. Se o programa for assinado, a assinatura digital deixa de valer.

### Entender com uma IA

**Copiar função** (página Código) e **Copiar resumo para IA** (Resumo) copiam o código, o contexto e as perguntas prontas para colar na IA que você usa. O app não envia nada sozinho e remove do texto chaves de formato conhecido, mas o resto do conteúdo vai junto: não use com arquivos confidenciais. Confira a resposta no código, porque a IA pode errar.

### Regras YARA

Clique em **Usar em regra** nas páginas Textos, Código ou Bytes para separar trechos e depois em **Criar regra com eles**. Trechos de código já saem com `??` nos endereços que mudam a cada compilação. As regras salvas rodam em todo arquivo aberto e aparecem no Resumo e no relatório. Em APK, a busca também passa pelo DEX e pelo manifesto.

Elas são arquivos `.yar` comuns, então regras de outras pessoas podem ser copiadas para a pasta (**Regras > Abrir pasta**). Por segurança, `include` fica desligado.

### Atalhos

| Tecla             | Ação                                                         |
| ----------------- | ------------------------------------------------------------ |
| `Ctrl+K`          | Buscar função, texto, importação, código, endereço ou página |
| `Ctrl+O`          | Abrir arquivo                                                |
| `Alt+←` e `Alt+→` | Voltar e avançar (os botões laterais do mouse também servem) |
| `N`               | Renomear a função aberta                                     |
| `;`               | Comentar a função ou a instrução selecionada                 |

## Rodar pelo código

Requisitos: [Node.js 22+](https://nodejs.org), [Rust estável](https://rustup.rs) e, no Windows, [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/).

```sh
npm ci
npm run app
```

`npm run app:build` gera o instalador. Para mexer só na interface, rode `npm run bridge` em um terminal e `npm run dev` em outro, e abra http://127.0.0.1:5173.

## Ferramentas externas

São opcionais e não vêm no app. Desmontagem, textos, importações, sinais, bytes e bytecode Android funcionam sem nenhuma delas; elas entram para recuperar código de alto nível.

| Ferramenta                                                                     | Recupera                        | Precisa de                        |
| ------------------------------------------------------------------------------ | ------------------------------- | --------------------------------- |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases)            | C aproximado de EXE, DLL e ELF  | JDK, na versão que ele pedir      |
| [JADX](https://github.com/skylot/jadx/releases)                                | Java de APK, DEX e JAR          | Java 11+                          |
| [Apktool](https://apktool.org/docs/install/)                                   | Smali e recursos; remonta o APK | Java 8+                           |
| [ILSpy](https://github.com/icsharpcode/ILSpy/tree/master/ICSharpCode.ILSpyCmd) | C# de programas .NET            | `dotnet tool install -g ilspycmd` |

O app procura todas ao abrir: variáveis de ambiente, PATH, raiz dos discos, Arquivos de Programas, Downloads e outras pastas comuns. Se houver mais de um Java, escolhe para cada ferramenta um que atenda à versão mínima. Só é preciso indicar uma pasta em **Configurações** se ele não achar.

## Limites

- A análise é estática. O app não executa amostras e não substitui um antivírus: os sinais são indícios, não um veredito.
- Código recuperado é uma aproximação. Nomes, tipos e comentários do original não voltam.
- Em ARM de 32 bits o assembly aparece, mas sem referências cruzadas.
- O APK remontado usa uma chave de teste. Apps que conferem a própria assinatura podem se recusar a abrir.
- Analise só arquivos que você tem direito de estudar. Para amostras suspeitas, use uma máquina virtual.

## Executar uma amostra com segurança

O app só faz análise estática. Se você precisar ver o programa rodando, faça em uma máquina virtual completa (VMware, VirtualBox ou Hyper-V), nunca no seu computador:

1. Crie uma máquina só para isso, sem suas contas, senhas ou arquivos.
2. Instale as ferramentas (x64dbg, Procmon, Wireshark, Frida) e tire um snapshot limpo.
3. Desligue a rede. Se a amostra precisar dela, use uma rede só entre máquinas virtuais, com o INetSim ou o FakeNet respondendo no lugar da internet.
4. Desligue pastas compartilhadas, área de transferência, arrastar e soltar e a passagem de dispositivos USB.
5. Leve a amostra em um ZIP com senha, para ela não abrir por engano no caminho.
6. Rode, anote e volte ao snapshot limpo. Não reaproveite a máquina depois da execução.
7. Mantenha o programa de virtualização atualizado. O isolamento reduz muito o risco, mas falhas que permitem escapar existem.

**Docker e WSL não substituem uma máquina virtual.** Contêineres dividem o kernel com o sistema em que rodam, e o WSL enxerga os discos do Windows. Além disso, um EXE não roda em um contêiner Linux. Para APK, use um emulador Android sem conta do Google.

## Estrutura

```text
src/                     interface (React + TypeScript)
  store.tsx              estado do app, navegação e tarefas
  pages/                 uma página por arquivo
  ui/                    listas, código, busca e mapa do arquivo
src-tauri/
  src/lib.rs             janela; só repassa pedidos ao motor
  engine/                motor em Rust, testável sem interface
    src/analyze.rs       identifica o arquivo e monta a análise
    src/native/          PE, ELF, funções, referências e desmontagem
    src/android/         APK, manifesto binário e DEX
    src/python/          pacote do PyInstaller e listagem dos módulos
    src/rules.rs         regras dos sinais
    src/suggest.rs       nomes sugeridos para as funções
    src/changes.rs       lista de alterações feitas na amostra
    src/yara.rs          regras YARA e trechos prontos
    src/folder.rs        análise de uma pasta inteira
    src/compare.rs       comparação entre versões
    src/prompt.rs        texto pronto para colar em uma IA
    src/tools.rs         detecção e comandos das ferramentas
    src/jobs.rs          processos em segundo plano
```

O trabalho de cada amostra fica na pasta de dados do app (**Configurações > Dados do app**), identificado pelo SHA-256: se o arquivo mudar de nome ou de pasta, nada se perde.

## Qualidade

```sh
npm run lint
npm test
npm run test:engine
```

## Versões

A cada push na `main`, se todos os testes passarem, o GitHub calcula a versão pelos commits, monta o instalador e publica em [Releases](https://github.com/lucasrennok/reverse-engineering-lab/releases). `feat` sobe o número do meio, `fix` e `perf` sobem o último, e `docs`, `test`, `ci` e parecidos não geram versão. Não é preciso mudar número nem criar tag à mão.
