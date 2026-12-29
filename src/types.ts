export type Page =
  | 'inicio'
  | 'resumo'
  | 'codigo'
  | 'textos'
  | 'importacoes'
  | 'bytes'
  | 'pacote'
  | 'relatorio'
  | 'comparar'
  | 'alteracoes'
  | 'regras'
  | 'pasta'
  | 'tarefas'
  | 'erros'
  | 'configuracoes';

/** Um lugar do app. Tudo que é clicável leva a um destes, e o histórico guarda a sequência. */
export type Place = {
  page: Page;
  /** Função ou importação. */
  id?: string;
  /** Instrução dentro da função. */
  at?: string;
  index?: number;
  offset?: number;
  tool?: string;
  path?: string;
  line?: number;
  find?: string;
  category?: string;
  /** Filtro inicial da página Textos. */
  query?: string;
  /** Quantos bytes destacar. */
  len?: number;
  entry?: string;
};

export type AppError = {
  area: string;
  message: string;
  detail: string;
  hint: string;
  page: string;
};

export type Settings = {
  theme: 'dark' | 'light' | 'system';
  codeSize: number;
  reopenLast: boolean;
  maxFileMb: number;
  minString: number;
  toolMinutes: number;
  threads: number;
  javaMemoryMb: number;
  ghidraFunctions: number;
  jadxDeobfuscate: boolean;
  paths: Record<string, string>;
};

export type Fact = { label: string; value: string; tone: '' | 'bom' | 'ruim'; help: string };
export type Area = 'code' | 'data' | 'resource' | 'import' | 'other';
export type Section = {
  name: string;
  va: string;
  vsize: number;
  offset: number;
  size: number;
  perms: string;
  entropy: number;
  area: Area;
};
export type Evidence = {
  label: string;
  kind: 'import' | 'string' | 'section' | 'package';
  target: string;
};
export type Level = 'alto' | 'atencao' | 'info';
export type Finding = {
  title: string;
  level: Level;
  topic: string;
  explain: string;
  evidence: Evidence[];
};
export type MapCell = { offset: number; entropy: number; area: Area; name: string };
export type Kind = 'pe' | 'dotnet' | 'elf' | 'apk' | 'dex' | 'jar' | 'zip' | 'raw';

export type Sample = {
  name: string;
  path: string;
  kind: Kind;
  kindLabel: string;
  size: number;
  md5: string;
  sha1: string;
  sha256: string;
  facts: Fact[];
  protections: Fact[];
  sections: Section[];
  findings: Finding[];
  map: MapCell[];
  warnings: string[];
  canPatch: boolean;
  entry: string | null;
  counts: {
    functions: number;
    strings: number;
    imports: number;
    exports: number;
    entries: number;
    decompiled: number;
  };
  /** Arquivos do Apktool que a pessoa editou. */
  edits: string[];
  /** Situação do APK remontado: ainda não existe, pronto ou anterior à última edição. */
  rebuilt: '' | 'pronto' | 'velho';
  yara: RuleMatch[];
  /** Falso quando a arquitetura não informa os destinos dos saltos. */
  canGraph: boolean;
  /** Ferramentas com pasta de saída pronta. */
  outputs: string[];
  /** Ferramentas que servem para este tipo de arquivo. */
  tools: string[];
  /** Versão do Python, quando o executável foi feito com o PyInstaller. */
  python: string | null;
  /** As que faltam para a análise completa. */
  pending: string[];
  notes: string;
  patches: number;
  parent: { name: string; path: string; entry: string } | null;
};

export type Recent = {
  sha256: string;
  name: string;
  path: string;
  kind: string;
  size: number;
  openedAt: number;
  exists: boolean;
  parent: string | null;
  work: number;
  patches: number;
};

export type Tool = {
  id: string;
  name: string;
  purpose: string;
  site: string;
  state: 'ok' | 'falta' | 'problema';
  path: string;
  version: string;
  source: 'manual' | 'automatico';
  message: string;
};

export type Job = {
  id: number;
  tool: string;
  label: string;
  sample: string;
  sampleName: string;
  state: 'rodando' | 'pronto' | 'falhou' | 'cancelado';
  started: number;
  ended: number;
  percent: number | null;
  message: string;
  error: AppError | null;
  log: string[];
};

export type Event = AppError & {
  id: number;
  time: number;
  level: 'erro' | 'aviso' | 'info';
  sample: string;
  count: number;
};

export type FunctionItem = {
  id: string;
  name: string;
  group: string;
  size: number;
  mark: boolean;
  code: boolean;
};
export type Target = {
  kind: 'function' | 'import' | 'string' | 'address' | 'local';
  id: string;
  label: string;
};
export type Line = {
  at: string;
  offset: number;
  bytes: string;
  op: string;
  args: string;
  /** Para onde a instrução pode desviar, dentro da função. */
  jumps: string[];
  flow: '' | 'call' | 'jump' | 'branch' | 'ret';
  target: Target | null;
  changed: boolean;
  comment: string | null;
  /** Chave do comentário desta instrução. */
  note: string;
};
export type User = { id: string; at: string; name: string; group: string; count: number };
export type Pseudo = { tool: 'ghidra' | 'jadx'; code: string; path?: string; line?: number | null };
export type FunctionDetail = {
  id: string;
  name: string;
  originalName: string;
  group: string;
  size: number;
  origin: string;
  signature: string | null;
  comment: string | null;
  mark: boolean;
  lines: Line[];
  truncated: boolean;
  callers: User[];
  calls: Target[];
  strings: Target[];
  pseudo: Pseudo | null;
  /** Onde o método está na saída do Apktool. */
  smali?: { path: string; line: number } | null;
};

export type TextItem = {
  index: number;
  value: string;
  category: string;
  source: string;
  offset: number | null;
  address: string | null;
  uses: number;
};
export type TextDetail = Omit<TextItem, 'uses'> & {
  users: User[];
  /** Como ficou depois de trocado, se foi. */
  now: string | null;
};
export type ImportItem = { id: string; library: string; name: string; uses: number };
export type ExportItem = { id: string; name: string };

export type Component = {
  kind: string;
  name: string;
  exported: boolean;
  permission: string;
  actions: string[];
  links: string[];
  /** Primeiro método que o Android chama neste componente. */
  start: string | null;
};
export type PackageInfo = {
  id: string;
  manifest: string;
  permissions: { name: string; sensitive: boolean; explain: string }[];
  components: Component[];
  entries: { name: string; size: number; packed: number }[];
};

export type SearchHit = {
  group: string;
  title: string;
  detail: string;
  go: Place | { address: string };
};

export type RuleMatch = {
  file: string;
  rule: string;
  tags: string[];
  meta: [string, string][];
  /** Vazio para o arquivo em si; nome do item quando é de dentro do pacote. */
  place: string;
  hits: { name: string; offset: number; len: number; preview: string }[];
};
export type RuleFile = {
  name: string;
  problem: { line: number; text: string } | null;
  rules: string[];
};

export type FunctionSide = { id: string; name: string; size: number };
type Listed = { total: number; items: string[] };
export type Sides = { here: Listed; there: Listed; changed?: Listed };
export type Comparison = {
  name: string;
  path: string;
  sha256: string;
  identical: boolean;
  counts: { same: number; changed: number; here: number; there: number };
  changed: { score: number; here: FunctionSide; there: FunctionSide }[];
  here: FunctionSide[];
  there: FunctionSide[];
  facts: { label: string; here: string; there: string }[];
  files: Sides;
  texts: Sides;
  imports: Sides;
  permissions: Sides;
};

/** O que dá para levar de uma versão para a outra. */
export type Carry = {
  names: number;
  comments: number;
  marks: number;
  notes: boolean;
  left: number;
};

export type FolderRow = {
  path: string;
  name: string;
  size: number;
  kind: Kind | null;
  kindLabel: string;
  findings: [Level, string][];
  yara: RuleMatch[];
  error: string;
};
export type FolderScan = {
  folder: string;
  total: number;
  done: number;
  cut: boolean;
  rules: string[];
  problems: string[];
  rows: FolderRow[];
};

export type Change = {
  kind: 'codigo' | 'texto' | 'bytes' | 'arquivo';
  offset?: number;
  len?: number;
  path?: string;
  before: string;
  after: string;
  place: string;
  go: Place;
};

export type Suggestion = {
  id: string;
  name: string;
  group: string;
  suggestion: string;
  reason: string;
  level: 'forte' | 'media' | 'fraca';
};
