# Sentinel Lab

Laboratório local de engenharia reversa: abra um EXE, DLL, ELF, APK, DEX ou JAR, siga as pistas até o código e guarde o que descobriu. Funciona sem internet e nunca executa a amostra.

A ideia central é que tudo leva a tudo. Um sinal leva à importação, a importação leva à função que a chama, a função mostra os textos que usa, e o texto mostra quem mais o usa. Nomes e comentários que você cria aparecem em todas as telas, no pseudocódigo e no relatório.

## O que dá para fazer

| Página          | Para quê                                                                                                                            |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| **Resumo**      | Identificação, hashes, proteções, seções, com o que foi feito e sinais que merecem atenção, com evidência                           |
| **Código**      | Funções com assembly (x86, x64, ARM64, ARM) ou bytecode Android, em lista ou gráfico de fluxo, lado a lado com C ou Java recuperado |
| **Textos**      | Strings ASCII, UTF-8 e UTF-16 separadas por tipo (URL, IP, registro, segredo...) e as funções que as usam                           |
| **Importações** | APIs do Windows, do Linux ou do Android e quem chama cada uma                                                                       |
| **Pacote**      | Manifesto, permissões e componentes do APK; abre um `.so` ou `.dex` de dentro como nova amostra                                     |
| **Bytes**       | Hexadecimal com busca, edição e exportação de uma cópia alterada                                                                    |
| **Comparar**    | Duas versões de um programa: funções que mudaram, instrução por instrução, textos, importações e arquivos                           |
| **Relatório**   | Anotações e exportação em HTML, Markdown ou JSON                                                                                    |
| **Regras**      | Editor de regras YARA com modelos, guia, conferência de erros e teste na amostra                                                    |
| **Tarefas**     | Andamento, saída ao vivo e cancelamento das ferramentas externas                                                                    |
| **Erros**       | O que falhou, a saída técnica completa e como resolver                                                                              |

A faixa no topo é o arquivo inteiro, do primeiro ao último byte: a cor diz o que há em cada trecho, a altura é a entropia e o vermelho indica conteúdo compactado ou cifrado. Clique nela para ir até lá.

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

## Rodar

Requisitos: [Node.js 22+](https://nodejs.org), [Rust estável](https://rustup.rs) e, no Windows, [Microsoft C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/).

```sh
npm ci
cargo install tauri-cli --version "^2" --locked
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
- O APK remontado sai sem assinatura; o Android só instala depois de assinado.
- Analise só arquivos que você tem direito de estudar. Para amostras suspeitas, use uma máquina virtual.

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
    src/rules.rs         regras dos sinais
    src/yara.rs          regras YARA e trechos prontos
    src/compare.rs       comparação entre versões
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
