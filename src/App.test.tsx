// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import App from './App';
import { call, pickFile, pickFolder } from './api';
import { AppProvider } from './store';
import type { Comparison, Sample, Settings, Tool } from './types';

vi.mock('./api', async (original) => ({
  ...(await original<typeof import('./api')>()),
  call: vi.fn(),
  pickFile: vi.fn(),
  pickFolder: vi.fn(),
  pickSave: vi.fn(),
}));

const settings: Settings = {
  theme: 'dark',
  codeSize: 13,
  reopenLast: true,
  maxFileMb: 512,
  minString: 5,
  toolMinutes: 30,
  threads: 0,
  javaMemoryMb: 0,
  ghidraFunctions: 2000,
  jadxDeobfuscate: false,
  paths: {},
};
const sample: Sample = {
  name: 'teste.exe',
  path: 'C:\\teste.exe',
  kind: 'pe',
  kindLabel: 'Executável Windows (PE)',
  size: 2048,
  md5: 'm',
  sha1: 's',
  sha256: 'h',
  facts: [{ label: 'Arquitetura', value: 'x86-64', tone: '', help: '' }],
  protections: [],
  sections: [
    {
      name: '.text',
      va: '0x401000',
      vsize: 512,
      offset: 512,
      size: 512,
      perms: 'r-x',
      entropy: 6,
      area: 'code',
    },
  ],
  findings: [
    {
      title: 'Abre outros programas',
      level: 'atencao',
      topic: 'Execução',
      explain: 'Explicação',
      evidence: [{ label: 'CreateProcessW', kind: 'import', target: '0x402000' }],
    },
  ],
  map: [{ offset: 0, entropy: 5, area: 'code', name: '.text' }],
  warnings: [],
  canPatch: true,
  canGraph: true,
  edits: [],
  rebuilt: '',
  yara: [],
  entry: '0x401000',
  counts: { functions: 1, strings: 1, imports: 1, exports: 0, entries: 0, decompiled: 0 },
  outputs: [],
  tools: ['ghidra'],
  pending: ['ghidra'],
  python: null,
  notes: '',
  patches: 0,
  parent: null,
};
const ghidra: Tool = {
  id: 'ghidra',
  name: 'Ghidra',
  purpose: 'Pseudocódigo',
  site: '',
  state: 'ok',
  path: 'D:\\ghidra',
  version: '12.2',
  source: 'automatico',
  message: '',
};
const user = { id: '0x401000', at: '0x401004', name: 'confere', group: '.text', count: 1 };
const line = {
  at: '0x401004',
  offset: 516,
  bytes: '7405',
  op: 'je',
  args: '0x40100b',
  jumps: [],
  flow: 'branch',
  target: null,
  changed: false,
  comment: null,
  note: '0x401004',
};

let answers: Record<string, unknown>;
const sent = (command: string) =>
  vi
    .mocked(call)
    .mock.calls.filter(([name]) => name === command)
    .map(([, args]) => args);

beforeEach(() => {
  // O jsdom não implementa rolagem.
  Element.prototype.scrollIntoView = () => {};
  answers = {
    start: {
      settings,
      defaults: settings,
      dataDir: '/dados',
      version: '0.2.0',
      recents: [],
      current: null,
    },
    detectTools: [ghidra],
    events: [],
    jobs: [],
    recents: [],
    open: sample,
    summary: sample,
    functions: {
      total: 1,
      items: [
        { id: '0x401000', name: 'confere', group: '.text', size: 9, mark: false, code: false },
      ],
    },
    function: {
      id: '0x401000',
      name: 'confere',
      originalName: 'sub_401000',
      group: '.text',
      size: 9,
      origin: 'símbolo',
      signature: null,
      comment: null,
      mark: false,
      lines: [line],
      truncated: false,
      callers: [],
      calls: [],
      strings: [],
      pseudo: null,
    },
    imports: {
      imports: [{ id: '0x402000', library: 'KERNEL32.dll', name: 'CreateProcessW', uses: 1 }],
      exports: [],
    },
    users: [user],
    usage: 10,
    search: [
      {
        group: 'Funções',
        title: 'confere',
        detail: '0x401000',
        go: { page: 'codigo', id: '0x401000' },
      },
    ],
    run: 7,
    rename: {},
    patchCode: {},
    clearEvents: null,
  };
  vi.mocked(call).mockImplementation((command, args) => {
    if (command === 'saveSettings') return Promise.resolve(args);
    if (!(command in answers)) return Promise.reject(new Error(`sem resposta para ${command}`));
    const answer = answers[command];
    return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
  });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openSample() {
  const mouse = userEvent.setup();
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  vi.mocked(pickFile).mockResolvedValue('C:\\teste.exe');
  await mouse.click(await screen.findByRole('button', { name: /Abrir um arquivo/ }));
  await screen.findByText('Sinais encontrados', { exact: false });
  return mouse;
}

it('só mostra páginas da amostra depois de abrir uma', async () => {
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  await screen.findByText(/Abrir um arquivo/);
  expect(screen.queryByRole('button', { name: /^Bytes/ })).toBeNull();
  cleanup();
  await openSample();
  expect(screen.getByRole('button', { name: /^Bytes/ })).toBeTruthy();
  // Pacote só faz sentido em APK, JAR e ZIP.
  expect(screen.queryByRole('button', { name: /^Pacote/ })).toBeNull();
});

it('do sinal à importação e dela até a instrução', async () => {
  const mouse = await openSample();
  await mouse.click(screen.getByRole('button', { name: 'CreateProcessW' }));
  await mouse.click(await screen.findByRole('button', { name: 'confere' }));
  const row = await screen.findByRole('option', { name: /je/ });
  await waitFor(() => expect(row.getAttribute('aria-selected')).toBe('true'));
  await mouse.click(screen.getByRole('button', { name: 'Inverter salto' }));
  expect(sent('patchCode')).toEqual([{ id: '0x401004', action: 'inverter' }]);
  await mouse.click(screen.getByTitle('Voltar (Alt+←)'));
  expect(await screen.findByText('Usada em')).toBeTruthy();
});

it('a busca global leva até a função', async () => {
  const mouse = await openSample();
  await mouse.keyboard('{Control>}k{/Control}');
  await mouse.type(screen.getByRole('textbox', { name: 'Buscar' }), 'confere');
  const list = screen.getByRole('listbox', { name: 'Resultados' });
  await within(list).findByRole('option', { name: /confere/ });
  await mouse.keyboard('{Enter}');
  await screen.findByRole('option', { name: /je/ });
  expect(sent('search')).toEqual([{ query: 'confere' }]);
});

it('renomeia com N e descompila só a função aberta', async () => {
  const mouse = await openSample();
  await mouse.click(screen.getByRole('button', { name: /^Código/ }));
  await screen.findByRole('option', { name: /je/ });
  await mouse.keyboard('n');
  const field = screen.getByRole('textbox', { name: 'Renomear (N)' });
  await mouse.clear(field);
  await mouse.type(field, 'valida_senha{Enter}');
  expect(sent('rename')).toEqual([{ id: '0x401000', text: 'valida_senha' }]);
  await mouse.click(await screen.findByRole('button', { name: /Descompilar esta função/ }));
  expect(sent('run')).toEqual([{ tool: 'ghidra', target: '0x401000' }]);
});

it('configurações salvam sozinhas e números só ao terminar de digitar', async () => {
  const mouse = await openSample();
  await mouse.click(screen.getByRole('button', { name: 'Configurações' }));
  await mouse.selectOptions(screen.getByRole('combobox', { name: 'Tema' }), 'light');
  expect(document.documentElement.dataset.theme).toBe('light');
  const minutes = screen.getByRole('spinbutton', { name: 'minutos' });
  await mouse.clear(minutes);
  await mouse.type(minutes, '9999');
  expect(sent('saveSettings')).toHaveLength(1);
  await mouse.tab();
  expect(sent('saveSettings').at(-1)).toMatchObject({ theme: 'light', toolMinutes: 600 });
});

it('mostra falhas na página Erros com detalhes e como resolver', async () => {
  const mouse = await openSample();
  answers.events = [
    {
      id: 1,
      time: Date.now(),
      level: 'erro',
      sample: 'teste.exe',
      area: 'Ghidra',
      message: 'O Ghidra não abriu',
      detail: 'linha técnica',
      hint: 'Escolha a pasta certa',
      page: 'configuracoes',
      count: 2,
    },
  ];
  answers.runAll = Object.assign(new Error('O Ghidra não abriu'), {
    hint: 'Escolha a pasta certa',
  });
  await mouse.click(screen.getByRole('button', { name: /Análise completa/ }));
  await mouse.click(await screen.findByRole('button', { name: 'Ver detalhes' }));
  expect(await screen.findByText('linha técnica')).toBeTruthy();
  expect(screen.getByText('2 vezes')).toBeTruthy();
  await mouse.click(screen.getByRole('button', { name: 'Abrir Configurações' }));
  expect(await screen.findByText('Procurar de novo')).toBeTruthy();
});

it('todas as páginas abrem e mostram o conteúdo', async () => {
  const mouse = userEvent.setup();
  answers.open = answers.summary = {
    ...sample,
    outputs: ['jadx'],
    tools: ['jadx'],
    patches: 1,
    counts: { ...sample.counts, entries: 1, exports: 1 },
  } satisfies Sample;
  answers.strings = {
    total: 1,
    counts: { url: 1 },
    items: [
      {
        index: 0,
        value: 'http://exemplo.com',
        category: 'url',
        source: 'ASCII',
        offset: 700,
        address: '0x4',
        uses: 1,
      },
    ],
  };
  answers.string = {
    index: 0,
    value: 'http://exemplo.com',
    category: 'url',
    source: 'ASCII',
    offset: 700,
    address: '0x4',
    now: null,
    users: [user],
  };
  answers.package = {
    id: 'app',
    manifest: '<manifest />',
    permissions: [{ name: 'android.permission.CAMERA', sensitive: true, explain: 'Usar a câmera' }],
    components: [
      {
        kind: 'Tela',
        name: 'app.Main',
        exported: true,
        permission: '',
        actions: [],
        links: [],
        start: '0x401000',
      },
    ],
    entries: [{ name: 'lib/arm64/libx.so', size: 10, packed: 5 }],
  };
  answers.hex = {
    offset: 0,
    total: 2048,
    hex: '4d5a'.padEnd(64, '0'),
    changed: [1],
    address: '0x401000',
  };
  answers.patchBytes = {};
  answers.findBytes = { offset: 16, len: 2, wrapped: false };
  answers.report = '<p>prévia</p>';
  answers.files = ['app/Main.java', 'app/Other.java'];
  answers.file = {
    path: 'app/Main.java',
    text: 'class Main {\n  void run() {}\n}',
    truncated: false,
  };
  answers.jobs = [
    {
      id: 1,
      tool: 'jadx',
      label: 'JADX em teste.exe',
      sample: 'h',
      sampleName: 'teste.exe',
      state: 'pronto',
      started: 0,
      ended: 5000,
      percent: null,
      message: '2 arquivos recuperados',
      error: null,
      log: ['pronto'],
    },
  ];
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  vi.mocked(pickFile).mockResolvedValue('C:\\teste.exe');
  await mouse.click(await screen.findByRole('button', { name: /Abrir um arquivo/ }));
  const visit = async (name: RegExp) => {
    const rail = screen.getByRole('navigation', { name: 'Páginas' });
    await mouse.click(await within(rail).findByRole('button', { name }));
  };

  // O filtro continua ao sair da página e voltar.
  await visit(/^Textos/);
  await mouse.type(await screen.findByRole('searchbox', { name: 'Filtrar textos' }), 'http');
  await visit(/^Resumo/);
  await visit(/^Textos/);
  expect(await screen.findByDisplayValue('http')).toBeTruthy();
  await mouse.click(await screen.findByRole('option', { name: /^http:\/\/exemplo\.com/ }));
  expect(await screen.findByRole('button', { name: 'confere' })).toBeTruthy();

  await visit(/^Bytes/);
  const grid = await screen.findByRole('grid');
  await screen.findByText('4d', { selector: '.cells span' });
  grid.focus();
  await mouse.keyboard('90');
  expect(sent('patchBytes')).toEqual([{ offset: 0, hex: '90' }]);
  await mouse.type(screen.getByRole('searchbox', { name: 'Buscar bytes' }), '4d 5a{Enter}');
  await waitFor(() => expect(sent('findBytes')).toHaveLength(1));

  await visit(/^Pacote/);
  expect(await screen.findByText('CAMERA')).toBeTruthy();
  await mouse.click(screen.getByRole('button', { name: 'Manifesto' }));
  expect(await screen.findByText('<manifest')).toBeTruthy();

  await visit(/^Código/);
  await mouse.click(screen.getByRole('button', { name: 'Java (JADX)' }));
  await mouse.click(await screen.findByRole('option', { name: 'app' }));
  await mouse.click(await screen.findByRole('option', { name: 'Main.java' }));
  await mouse.type(await screen.findByRole('textbox', { name: 'Buscar neste código' }), 'run');
  expect(await screen.findByText('1 de 1')).toBeTruthy();

  await visit(/^Relatório/);
  expect(await screen.findByTitle('Prévia do relatório')).toBeTruthy();
  await visit(/^Tarefas/);
  expect(await screen.findByText('2 arquivos recuperados')).toBeTruthy();
});

it('compara, escreve uma regra com um trecho do código e vê o gráfico', async () => {
  const mouse = await openSample();
  answers.snippet = { kind: 'codigo', text: '{ 74 05 }' };
  answers.rules = [];
  answers.checkRule = { problem: { line: 2, text: 'falta algo' }, rules: [] };
  answers.testRule = [];
  answers.saveRule = null;
  await mouse.click(screen.getByRole('button', { name: /^Código/ }));
  await mouse.click(await screen.findByRole('option', { name: /je/ }));
  await mouse.click(screen.getByRole('button', { name: 'Usar em regra' }));
  expect(sent('snippet')).toEqual([{ kind: 'codigo', id: '0x401000', target: '0x401004', len: 8 }]);
  await mouse.click(screen.getByRole('button', { name: 'Gráfico' }));
  expect(await screen.findByRole('group', { name: 'Gráfico da função' })).toBeTruthy();

  await mouse.click(screen.getByRole('button', { name: /^Regras/ }));
  await mouse.click(await screen.findByRole('button', { name: 'Criar regra com eles' }));
  const editor = await screen.findByRole<HTMLTextAreaElement>('textbox', {
    name: 'Texto da regra',
  });
  expect(editor.value).toContain('$codigo1 = { 74 05 }');
  expect(await screen.findByRole('button', { name: 'Linha 2: falta algo' })).toBeTruthy();
  await mouse.click(screen.getByRole('button', { name: 'Salvar' }));
  expect(sent('saveRule')).toMatchObject([{ name: 'teste', on: true }]);

  const none = { here: { total: 0, items: [] }, there: { total: 0, items: [] } };
  answers.compare = {
    name: 'velho.exe',
    path: 'C:\\velho.exe',
    sha256: 'v',
    identical: false,
    counts: { same: 5, changed: 1, here: 0, there: 0 },
    changed: [
      {
        score: 80,
        here: { id: '0x401000', name: 'confere', size: 9 },
        there: { id: '0x401100', name: 'confere', size: 7 },
      },
    ],
    here: [],
    there: [],
    facts: [],
    files: none,
    imports: none,
    permissions: none,
    texts: { ...none, here: { total: 1, items: ['senha nova'] } },
  } satisfies Comparison;
  answers.compareFunction = {
    here: 'confere',
    there: 'confere',
    rows: [{ same: false, here: line, there: null }],
  };
  await mouse.click(screen.getByRole('button', { name: 'Comparar' }));
  vi.mocked(pickFile).mockResolvedValue('C:\\velho.exe');
  await mouse.click(await screen.findByRole('button', { name: 'Outro arquivo' }));
  expect(await screen.findByText(/80% parecida/)).toBeTruthy();
  await waitFor(() =>
    expect(sent('compareFunction')).toEqual([{ id: '0x401000', target: '0x401100' }]),
  );
  await mouse.click(screen.getByRole('button', { name: /^Textos 1/ }));
  expect(await screen.findByText('senha nova')).toBeTruthy();
});

it('edita um Smali, remonta e avisa antes de perder as edições', async () => {
  const mouse = userEvent.setup();
  const apk: Sample = {
    ...sample,
    kind: 'apk',
    sections: [],
    outputs: ['apktool'],
    tools: ['apktool'],
    edits: ['smali/Main.smali'],
    rebuilt: 'velho',
  };
  answers.open = answers.summary = apk;
  answers.detectTools = [{ ...ghidra, id: 'apktool', name: 'Apktool' }];
  answers.files = ['smali/Main.smali'];
  answers.file = { path: 'smali/Main.smali', text: '.class LMain;', truncated: false };
  answers.saveFile = null;
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  vi.mocked(pickFile).mockResolvedValue('C:\\teste.apk');
  await mouse.click(await screen.findByRole('button', { name: /Abrir um arquivo/ }));
  await mouse.click(await screen.findByRole('button', { name: /^Código/ }));
  await mouse.click(screen.getByRole('button', { name: 'Smali e recursos (Apktool)' }));
  await mouse.click(await screen.findByRole('button', { name: 'Main.smali' }));
  await mouse.click(await screen.findByRole('button', { name: 'Editar' }));
  await mouse.type(screen.getByRole('textbox', { name: 'Editar smali/Main.smali' }), ' # nota');
  await mouse.click(screen.getByRole('button', { name: 'Salvar' }));
  expect(sent('saveFile')).toHaveLength(1);
  expect((sent('saveFile')[0] as { text: string }).text).toContain('# nota');

  expect(screen.getByText(/edições depois da última montagem/)).toBeTruthy();
  await mouse.click(screen.getByRole('button', { name: 'Remontar APK' }));
  await mouse.click(screen.getByRole('button', { name: /Refazer com Apktool/ }));
  await mouse.click(screen.getByRole('button', { name: 'Cancelar' }));
  expect(sent('run')).toEqual([{ tool: 'remontar', target: '' }]);
});

it('copia a função com o pedido pronto para uma IA', async () => {
  const mouse = await openSample();
  answers.prompt = 'pedido pronto';
  await mouse.click(screen.getByRole('button', { name: /^Código/ }));
  await mouse.click(await screen.findByRole('button', { name: 'Copiar função' }));
  expect(sent('prompt')).toEqual([{ id: '0x401000', on: false }]);
  expect(await navigator.clipboard.readText()).toBe('pedido pronto');
});

it('analisa uma pasta e filtra pela regra', async () => {
  const mouse = userEvent.setup();
  const row = {
    path: '/p/a.exe',
    name: 'a.exe',
    size: 10,
    kind: 'pe',
    kindLabel: 'Executável Windows (PE)',
    findings: [['alto', 'Injeta código']],
    yara: [{ file: 'f', rule: 'minha_regra', tags: [], meta: [], place: '', hits: [] }],
    error: '',
  };
  answers.scanFolder = 7;
  answers.jobs = [
    {
      id: 7,
      tool: 'pasta',
      label: 'Analisar pasta p',
      sample: '',
      sampleName: '',
      state: 'pronto',
      started: 0,
      ended: 1,
      percent: null,
      message: 'ok',
      error: null,
      log: [],
    },
  ];
  answers.folderRows = {
    folder: '/p',
    total: 2,
    done: 2,
    cut: false,
    rules: ['minha_regra'],
    problems: [],
    rows: [{ ...row, path: '/p/b.txt', name: 'b.txt', kind: 'raw', findings: [], yara: [] }, row],
  };
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  vi.mocked(pickFolder).mockResolvedValue('/p');
  await mouse.click(await screen.findByRole('button', { name: /Analisar uma pasta inteira/ }));
  const list = await screen.findByRole('listbox', { name: 'Arquivos da pasta' });
  // Quem bateu com uma regra vem primeiro.
  expect(within(list).getAllByRole('option')[0].textContent).toContain('a.exe');
  await mouse.click(screen.getByRole('button', { name: /^minha_regra/ }));
  expect(within(list).queryByText('b.txt')).toBeNull();
  await mouse.click(within(list).getByText('a.exe'));
  await mouse.click(await screen.findByRole('button', { name: 'Abrir para análise' }));
  expect(sent('open')).toContainEqual({ path: '/p/a.exe' });
  await mouse.click(await screen.findByRole('button', { name: 'Análise completa' }));
  expect(sent('runAll')).toHaveLength(1);
});

it('aceita e recusa sugestões de nome', async () => {
  const mouse = userEvent.setup();
  answers.suggestions = {
    refused: 0,
    items: [
      {
        id: '0x401000',
        name: 'sub_401000',
        group: '.text',
        suggestion: 'le_config',
        reason: 'O texto começa com esse nome',
        level: 'forte',
      },
      {
        id: '0x401100',
        name: 'sub_401100',
        group: '.text',
        suggestion: 'usa_Sleep',
        reason: 'Usa Sleep',
        level: 'fraca',
      },
    ],
  };
  answers.acceptNames = answers.refuseName = { patches: 0 };
  answers.start = { ...(answers.start as object), current: sample };
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  await mouse.click(await screen.findByRole('button', { name: /^Código/ }));
  await mouse.click(await screen.findByRole('button', { name: /Sugerir nomes/ }));
  await mouse.click(await screen.findByRole('button', { name: 'Aceitar le_config' }));
  expect(sent('acceptNames')).toEqual([[['0x401000', 'le_config']]]);
  await mouse.click(await screen.findByRole('button', { name: 'Recusar usa_Sleep' }));
  expect(sent('refuseName')).toEqual([{ id: '0x401100', on: true }]);
});

it('desfaz uma alteração sem mexer nas outras', async () => {
  const mouse = userEvent.setup();
  const edited = { ...sample, patches: 3 };
  answers.start = { ...(answers.start as object), current: edited };
  answers.summary = edited;
  answers.undoPatches = { patches: 1 };
  answers.changes = [
    {
      kind: 'codigo',
      offset: 512,
      len: 2,
      before: 'je 0x401010',
      after: 'jne 0x401010',
      place: 'confere em 0x401000',
      go: { page: 'codigo', id: '0x401000', at: '0x401000' },
    },
    {
      kind: 'texto',
      offset: 900,
      len: 5,
      before: 'senha',
      after: 'outra',
      place: 'posição 0x384',
      go: { page: 'textos', index: 0 },
    },
  ];
  render(
    <AppProvider>
      <App />
    </AppProvider>,
  );
  await mouse.click(await screen.findByRole('button', { name: /^Alterações/ }));
  expect(await screen.findByText('jne 0x401010')).toBeTruthy();
  await mouse.click(screen.getByRole('button', { name: 'Desfazer posição 0x384' }));
  expect(sent('undoPatches')).toEqual([{ offset: 900, len: 5 }]);
});
