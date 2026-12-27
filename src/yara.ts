import type { Kind, Sample } from './types';

export type Snippet = { kind: 'texto' | 'codigo' | 'bytes'; text: string };

/** "Meu App-1.exe" → "meu_app_1": nomes de regra só aceitam letras sem acento, números e _. */
export function ruleName(text: string): string {
  const name = text
    .replace(/\.[^.]*$/, '')
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return /^[a-z]/.test(name) ? name : `amostra_${name}`.replace(/_$/, '');
}

/** Começo do arquivo, que diz o formato. Descarta de saída o que não interessa e deixa a regra rápida. */
function header(kind: Kind): string {
  if (kind === 'pe' || kind === 'dotnet')
    return 'uint16(0) == 0x5A4D and // começa com "MZ": é um PE\n        ';
  if (kind === 'elf') return 'uint32(0) == 0x464C457F and // começa com 7F "ELF"\n        ';
  if (kind === 'apk' || kind === 'dex')
    return 'uint32(0) == 0x0A786564 and // começa com "dex": é o código do app\n        ';
  return '';
}

/** Regra pronta com os trechos que a pessoa separou durante a análise. */
export function build(
  sample: Pick<Sample, 'name' | 'kind' | 'sha256'>,
  snippets: Snippet[],
): string {
  const counts: Record<string, number> = {};
  const lines = snippets.map(({ kind, text }) => {
    counts[kind] = (counts[kind] ?? 0) + 1;
    return `        $${kind}${counts[kind]} = ${text}`;
  });
  const total = snippets.length;
  const need = total <= 2 ? 'all of them' : `${Math.ceil((total * 2) / 3)} of them`;
  return `rule ${ruleName(sample.name)}
{
    meta:
        descricao = "Diga aqui o que esta regra identifica"
        amostra = "${sample.sha256}"

    strings:
${lines.join('\n')}

    condition:
        ${header(sample.kind)}${need}
}
`;
}

/** Coloca o texto como variável dentro de `strings:` da regra em edição, com um nome livre. */
export function insert(rule: string, snippet: Snippet): string {
  let number = 1;
  while (rule.includes(`$${snippet.kind}${number} `)) number += 1;
  const line = `        $${snippet.kind}${number} = ${snippet.text}\n`;
  const section = /^[ \t]*condition[ \t]*:/m.exec(rule);
  if (!section) return `${rule}\n${line}`;
  const before = rule.slice(0, section.index).trimEnd();
  const title = /^[ \t]*strings[ \t]*:/m.test(before) ? '' : '\n    strings:\n';
  return `${before}\n${title}${line}\n${rule.slice(section.index)}`;
}

export const TEMPLATES: { name: string; when: string; text: string }[] = [
  {
    name: 'Textos de um programa',
    when: 'O começo mais simples: frases que só aquele programa tem.',
    text: `rule programa_por_textos
{
    meta:
        descricao = "Identifica o programa X pelas mensagens dele"

    strings:
        // Prefira frases inteiras. "error" ou "kernel32.dll" aparecem em todo lugar.
        $a = "Mensagem que so este programa mostra" ascii wide
        $b = "outra frase bem especifica" ascii wide nocase
        $c = "C:\\\\projetos\\\\programa\\\\release" ascii

    condition:
        uint16(0) == 0x5A4D and   // é um EXE ou DLL
        filesize < 5MB and        // evita gastar tempo em arquivo que não pode ser ele
        2 of them                 // tolera uma versão que mudou uma das frases
}
`,
  },
  {
    name: 'Trecho de código',
    when: 'Pega versões recompiladas, em que os textos mudaram mas a lógica não.',
    text: `rule rotina_conhecida
{
    meta:
        descricao = "Laço de XOR usado para decifrar textos"

    strings:
        $laco = {
            8A 04 0F         // mov al, [rdi+rcx]
            34 ??            // xor al, chave   (?? = qualquer byte)
            88 04 0F         // mov [rdi+rcx], al
            48 FF C1         // inc rcx
            [0-6]            // até 6 bytes quaisquer
            (72 | 75) ??     // jb ou jne de volta ao começo
        }

    condition:
        uint16(0) == 0x5A4D and $laco
}
`,
  },
  {
    name: 'APIs combinadas',
    when: 'Procura um comportamento, e não um programa específico.',
    text: `import "pe"

rule injecao_em_outro_processo
{
    meta:
        descricao = "Importa o trio usado para rodar código em outro processo"
        observacao = "Depuradores e antivírus também batem aqui"

    condition:
        pe.is_pe and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "CreateRemoteThread")
}
`,
  },
  {
    name: 'EXE compactado',
    when: 'Usa a estrutura do arquivo, sem nenhum texto.',
    text: `import "pe"
import "math"

rule exe_compactado
{
    meta:
        descricao = "Alguma seção executável parece compactada ou cifrada"

    condition:
        pe.is_pe and
        for any secao in pe.sections : (
            secao.characteristics & pe.SECTION_MEM_EXECUTE != 0 and
            secao.raw_data_size > 4096 and
            math.entropy(secao.raw_data_offset, secao.raw_data_size) > 7.2
        )
}
`,
  },
  {
    name: 'Endereços de rede',
    when: 'Expressão regular para URLs com um formato conhecido.',
    text: `rule fala_com_servidor
{
    meta:
        descricao = "Contém o endereço de um servidor conhecido"

    strings:
        $dominio = "servidor-exemplo.com" ascii wide nocase
        $caminho = /https?:\\/\\/[a-z0-9.-]{4,60}\\/gate\\.php\\?id=[0-9a-f]{8}/ ascii wide

    condition:
        any of them
}
`,
  },
  {
    name: 'App Android',
    when: 'O app procura também dentro do classes.dex e do manifesto.',
    text: `rule app_que_le_sms
{
    meta:
        descricao = "O código recebe SMS e envia para fora"

    strings:
        $recebe = "android.provider.Telephony.SMS_RECEIVED"
        $corpo  = "getMessageBody"
        $envia  = "Landroid/telephony/SmsManager;"

    condition:
        uint32(0) == 0x0A786564 and   // "dex" + quebra de linha: é um classes.dex
        all of them
}
`,
  },
];

export const GUIDE: { title: string; text: string; code: string }[] = [
  {
    title: 'Uma regra tem três partes',
    text: 'meta é só anotação sua. strings diz o que procurar. condition decide se a regra bate.',
    code: 'rule nome_da_regra\n{\n    meta:\n        descricao = ""\n    strings:\n        $a = "texto"\n    condition:\n        $a\n}\n',
  },
  {
    title: 'Texto',
    text: 'wide procura em UTF-16, comum no Windows. nocase ignora maiúsculas. fullword não casa no meio de outra palavra.',
    code: '$t = "minha senha" ascii wide nocase fullword',
  },
  {
    title: 'Bytes',
    text: '?? é qualquer byte, [2-4] pula de 2 a 4 bytes e (A | B) aceita um ou outro. Use ?? no lugar de endereços.',
    code: '$b = { E8 ?? ?? ?? ?? 85 C0 (74 | 75) ?? }',
  },
  {
    title: 'Expressão regular',
    text: 'Para o que varia. Sempre deixe um pedaço fixo de pelo menos 4 letras, senão a busca fica lenta.',
    code: '$r = /chave=[A-F0-9]{16}/ ascii',
  },
  {
    title: 'Quantos precisam aparecer',
    text: 'all of them exige todos, any of them aceita um, 2 of ($t*) conta só os que começam com $t.',
    code: '2 of ($t*) and #a > 3',
  },
  {
    title: 'Formato e tamanho',
    text: 'Comece a condição por eles: é o que descarta mais rápido o que não interessa.',
    code: 'uint16(0) == 0x5A4D and filesize < 2MB',
  },
];
