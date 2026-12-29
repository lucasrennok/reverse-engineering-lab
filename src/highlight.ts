export type Token = {
  text: string;
  kind: '' | 'word' | 'key' | 'text' | 'number' | 'note' | 'tag';
};

const KEYWORDS = new Set(
  (
    'abstract as bool boolean break byte case catch char class code const continue default delete do double else enum ' +
    'extends false final finally float for foreach goto if implements import in instanceof int interface internal is ' +
    'long namespace native new null object out override package private protected public readonly ref return sealed ' +
    'short signed sizeof static string struct super switch synchronized this throw throws transient true try typedef ' +
    'uint ulong undefined undefined1 undefined2 undefined4 undefined8 union unsigned using var virtual void volatile while'
  ).split(' '),
);

const CODE =
  /(\/\/.*|\/\*.*?(?:\*\/|$))|("(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?)|(\b0x[0-9a-fA-F]+\w*|\b\d[\d.]*\w*)|([A-Za-z_$][\w$]*)/g;
const XML = /(<!--.*?(?:-->|$))|("[^"]*")|(<\/?[\w:.-]+|\/?>)/g;
const SMALI =
  /(#.*)|("(?:\\.|[^"\\])*"?)|(\b-?0x[0-9a-fA-F]+\w*|\b\d+\b)|(^\s*\.[\w-]+|:[\w]+)|([A-Za-z_$][\w$/-]*)/g;

/** Listagem de módulos Python: comentário, texto, número e a instrução. */
const PYASM =
  /(#.*)|('(?:\\.|[^'\\])*'?)|(\b0x[0-9a-fA-F]+|\b\d[\d.]*\b)|(^(?:def|class)\b|\bvai para\b|(?<=^ {2}[ >] +\d+ {2})[A-Z_0-9]+)|([A-Za-z_$][\w$]*)/g;

export type Language = 'code' | 'xml' | 'smali' | 'pyasm';

export function language(path: string): Language {
  if (path.endsWith('.pyasm')) return 'pyasm';
  if (path.endsWith('.xml') || path.endsWith('.html') || path.endsWith('.csproj')) return 'xml';
  return path.endsWith('.smali') ? 'smali' : 'code';
}

/** Colore uma linha. É um leitor simples de propósito: precisa ser rápido, não perfeito. */
export function highlight(line: string, kind: Language): Token[] {
  const out: Token[] = [];
  let last = 0;
  const push = (text: string, token: Token['kind']) => {
    if (text) out.push({ text, kind: token });
  };
  // Continuação de comentário de bloco, no estilo " * texto".
  if (kind === 'code' && /^\s*\*(?:\s|\/|$)/.test(line)) return [{ text: line, kind: 'note' }];
  const pattern = kind === 'xml' ? XML : kind === 'smali' ? SMALI : kind === 'pyasm' ? PYASM : CODE;
  for (const match of line.matchAll(pattern)) {
    push(line.slice(last, match.index), '');
    const [text, note, quoted, third, fourth] = match;
    if (note) push(text, 'note');
    else if (quoted) push(text, 'text');
    else if (third) push(text, kind === 'xml' ? 'tag' : 'number');
    else if (kind === 'smali' || kind === 'pyasm') push(text, fourth ? 'key' : '');
    else push(text, KEYWORDS.has(text) ? 'key' : 'word');
    last = match.index + text.length;
  }
  push(line.slice(last), '');
  return out;
}
