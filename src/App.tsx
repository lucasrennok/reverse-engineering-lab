import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Archive,
  Bell,
  Bug,
  Check,
  ChevronRight,
  CircleHelp,
  FileArchive,
  FileCode2,
  FileSearch,
  Fingerprint,
  FolderOpen,
  Gauge,
  HardDrive,
  History,
  ListChecks,
  LockKeyhole,
  Network,
  Plus,
  ScanSearch,
  Search,
  Settings2,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { isTauri, invoke } from '@tauri-apps/api/core';
import { open } from '@tauri-apps/plugin-dialog';
import { analyzeArtifact, type Report } from './core/analyze';

type Decompilation = { name: string; kind: string; tool: string; output: string };
type LocalToolResult = {
  name: string;
  tool: string;
  output_dir: string;
  file_count: number;
  total_bytes: number;
  files: string[];
};
type ToolPaths = { javaHome: string; ghidraHome: string; jadxHome: string; apktoolPath: string };
type LogEntry = { id: string; time: string; kind: 'success' | 'error' | 'info'; message: string };
type SavedSession = {
  report: Report | null;
  path: string | null;
  decompilation: Decompilation | null;
  jadx: LocalToolResult | null;
  apktool: LocalToolResult | null;
};
const SESSION_KEY = 'sentinel.session.v2';
const SETTINGS_KEY = 'sentinel.settings.v2';
const LOG_KEY = 'sentinel.logs.v2';
const emptySession: SavedSession = {
  report: null,
  path: null,
  decompilation: null,
  jadx: null,
  apktool: null,
};
const emptyPaths: ToolPaths = { javaHome: '', ghidraHome: '', jadxHome: '', apktoolPath: '' };
const tabs: Array<[string, LucideIcon]> = [
  ['Visão geral', Gauge],
  ['Análise estática', FileSearch],
  ['Descompilação', FileCode2],
  ['Comportamento', Activity],
  ['Rede', Network],
  ['Ameaças', Bug],
  ['Relatórios', Archive],
  ['Logs', History],
];
const pageDescriptions: Record<string, string> = {
  'Visão geral': 'Uma amostra ativa e seus resultados compartilhados entre as ferramentas.',
  'Análise estática': 'Cabeçalho, hash SHA-256 e strings da amostra ativa.',
  Descompilação: 'Execute a ferramenta compatível na mesma amostra já selecionada.',
  Comportamento: 'Execução dinâmica ainda não está habilitada com isolamento verificável.',
  Rede: 'Indicadores de rede encontrados nas strings da amostra ativa.',
  Ameaças: 'Regras heurísticas locais aplicadas às strings; não é um veredito antivírus.',
  Relatórios: 'Resultados e saídas das ferramentas desta amostra.',
  Logs: 'Histórico local das ações, conclusões e erros desta sessão.',
  Configurações: 'Caminhos das ferramentas e preferências da interface.',
};
function readJson<T>(key: string, fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return value ? (JSON.parse(value) as T) : fallback;
  } catch {
    return fallback;
  }
}
function fmt(n: number) {
  return n < 1024
    ? `${n} B`
    : n < 1048576
      ? `${(n / 1024).toFixed(1)} KB`
      : `${(n / 1048576).toFixed(2)} MB`;
}
function errorText(error: unknown, fallback: string) {
  if (typeof error === 'string' && error.trim()) return error;
  if (error instanceof Error && error.message) return error.message;
  return fallback;
}
function extractIndicators(strings: string[]) {
  const values = new Set<string>();
  const pattern =
    /https?:\/\/[^\s"'<>]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|dev|app|xyz|top|info)\b/gi;
  for (const line of strings) for (const match of line.matchAll(pattern)) values.add(match[0]);
  return [...values].slice(0, 200);
}
function threatRules(report: Report | null) {
  if (!report) return [];
  const haystack = report.strings.join('\n').toLowerCase();
  const rules: Array<[RegExp, string, string]> = [
    [
      /powershell[^\n]{0,120}(?:-enc|downloadstring|invoke-webrequest)/i,
      'PowerShell com padrão de download/execução',
      'Alta',
    ],
    [
      /(?:https?:\/\/|ftp:\/\/)[^\s]{0,180}\.(?:exe|dll|ps1|bat)(?:\b|\?)/i,
      'URL aponta para payload executável',
      'Média',
    ],
    [
      /\b(?:mimikatz|procdump|sekurlsa|lsass\.dmp)\b/i,
      'Referência a ferramenta/artefato de credenciais',
      'Alta',
    ],
    [
      /\b(?:runonce|currentversion\\run|schtasks\.exe)\b/i,
      'Referência a mecanismo comum de persistência',
      'Média',
    ],
    [
      /\b(?:rundll32|regsvr32|mshta)\.exe\b/i,
      'Referência a binário frequentemente usado em execução indireta',
      'Baixa',
    ],
  ];
  return rules
    .filter(([pattern]) => pattern.test(haystack))
    .map(([, title, severity]) => ({ title, severity }));
}
export default function App() {
  const initialSession = readJson(SESSION_KEY, emptySession);
  const [active, setActive] = useState('Visão geral');
  const [session, setSession] = useState<SavedSession>(initialSession);
  const [paths, setPaths] = useState<ToolPaths>(() => readJson(SETTINGS_KEY, emptyPaths));
  const [logs, setLogs] = useState<LogEntry[]>(() => readJson(LOG_KEY, []));
  const [theme, setTheme] = useState<'dark' | 'light'>(() => readJson('sentinel.theme.v1', 'dark'));
  const [busy, setBusy] = useState(false);
  const [busyLabel, setBusyLabel] = useState('');
  const [error, setError] = useState('');
  const [showNotifications, setShowNotifications] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [search, setSearch] = useState('');
  const input = useRef<HTMLInputElement>(null);
  const report = session.report;

  useEffect(() => {
    if (session.report) localStorage.setItem(SESSION_KEY, JSON.stringify(session));
    else localStorage.removeItem(SESSION_KEY);
  }, [session]);
  useEffect(() => localStorage.setItem(SETTINGS_KEY, JSON.stringify(paths)), [paths]);
  useEffect(() => {
    if (logs.length) localStorage.setItem(LOG_KEY, JSON.stringify(logs.slice(0, 100)));
    else localStorage.removeItem(LOG_KEY);
  }, [logs]);
  useEffect(() => setError(''), [active]);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('sentinel.theme.v1', JSON.stringify(theme));
  }, [theme]);

  function addLog(kind: LogEntry['kind'], message: string) {
    const item = {
      id: globalThis.crypto?.randomUUID?.() ?? `${Date.now()}-${Math.random()}`,
      time: new Date().toLocaleString(),
      kind,
      message,
    };
    setLogs((current) => [item, ...current].slice(0, 100));
  }
  function fail(error: unknown, fallback: string) {
    const message = errorText(error, fallback);
    setError(message);
    addLog('error', message);
  }
  function setNewReport(nextReport: Report, path: string | null) {
    setSession({ report: nextReport, path, decompilation: null, jadx: null, apktool: null });
    setError('');
    addLog('success', `Inspeção estática concluída: ${nextReport.name}`);
  }
  async function analyzeBrowserFile(file?: File) {
    if (!file) return;
    setBusy(true);
    setBusyLabel(`Inspecionando ${file.name}…`);
    try {
      setNewReport(await analyzeArtifact(file), null);
    } catch (e) {
      fail(e, 'Não foi possível ler o arquivo selecionado.');
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }
  async function chooseArtifact() {
    if (!isTauri()) {
      input.current?.click();
      return;
    }
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: 'Artefatos', extensions: ['exe', 'apk', 'elf'] }],
      });
      if (typeof selected !== 'string') return;
      setBusy(true);
      setBusyLabel(`Inspecionando ${selected.split(/[\\/]/).pop()}…`);
      const nextReport = await invoke<Report>('analyze_path', { path: selected });
      setNewReport(nextReport, selected);
    } catch (e) {
      fail(e, 'Não foi possível analisar o arquivo.');
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }
  async function decompileBinary() {
    if (!session.path || !report) {
      fail(
        'Selecione novamente a amostra no app desktop para disponibilizar seu caminho às ferramentas.',
        'Selecione uma amostra.',
      );
      return;
    }
    if (report.kind === 'APK') {
      fail(
        'Para APK, use JADX ou Apktool. Ghidra aceita executáveis PE e ELF.',
        'Formato incompatível.',
      );
      return;
    }
    if (!isTauri()) {
      fail('A descompilação requer a aplicação desktop.', 'Abra o app desktop.');
      return;
    }
    setBusy(true);
    setBusyLabel(`Ghidra analisando ${report.name}…`);
    setError('');
    addLog('info', `Ghidra iniciou: ${report.name}`);
    try {
      const result = await invoke<Decompilation>('decompile_path', {
        path: session.path,
        ghidraHome: paths.ghidraHome || null,
        javaHome: paths.javaHome || null,
      });
      setSession((current) => ({ ...current, decompilation: result }));
      addLog('success', `Ghidra concluiu: ${report.name}`);
    } catch (e) {
      fail(e, 'A descompilação falhou. Consulte os detalhes e os logs.');
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }
  async function runAndroidTool(tool: 'jadx' | 'apktool') {
    if (!session.path || report?.kind !== 'APK') {
      fail(
        'Selecione um APK como amostra ativa antes de executar essa ferramenta.',
        'É necessário selecionar um APK.',
      );
      return;
    }
    if (!isTauri()) {
      fail('JADX e Apktool requerem a aplicação desktop.', 'Abra o app desktop.');
      return;
    }
    setBusy(true);
    setBusyLabel(`${tool === 'jadx' ? 'JADX' : 'Apktool'} analisando ${report.name}…`);
    setError('');
    addLog('info', `${tool === 'jadx' ? 'JADX' : 'Apktool'} iniciou: ${report.name}`);
    try {
      const result = await invoke<LocalToolResult>(
        tool === 'jadx' ? 'decompile_apk_jadx' : 'decode_apktool',
        tool === 'jadx'
          ? {
              path: session.path,
              jadxHome: paths.jadxHome || null,
              javaHome: paths.javaHome || null,
            }
          : {
              path: session.path,
              apktoolPath: paths.apktoolPath || null,
              javaHome: paths.javaHome || null,
            },
      );
      setSession((current) => ({ ...current, [tool]: result }));
      addLog('success', `${result.tool} concluiu: ${report.name} (${result.file_count} arquivos)`);
    } catch (e) {
      fail(e, `${tool} falhou. Consulte os detalhes e os logs.`);
    } finally {
      setBusy(false);
      setBusyLabel('');
    }
  }
  function downloadReport() {
    if (!report) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify({ ...session, exportedAt: new Date().toISOString() }, null, 2)], {
        type: 'application/json',
      }),
    );
    const link = document.createElement('a');
    link.href = url;
    link.download = `${report.name}.sentinel-report.json`;
    link.click();
    URL.revokeObjectURL(url);
    addLog('success', `Relatório exportado: ${report.name}`);
  }
  async function clearHistory() {
    if (
      !window.confirm('Apagar a amostra ativa, os logs e as saídas decodificadas do Sentinel Lab?')
    )
      return;
    if (isTauri()) {
      try {
        await invoke('clear_recovered_outputs');
      } catch (e) {
        fail(e, 'Não foi possível remover os arquivos gerados pelo app.');
        return;
      }
    }
    setSession(emptySession);
    setLogs([]);
    setError('');
    localStorage.removeItem(SESSION_KEY);
    localStorage.removeItem(LOG_KEY);
  }
  function savePaths(next: ToolPaths) {
    setPaths(next);
    setError('');
    addLog('success', 'Caminhos de ferramentas salvos para esta aplicação.');
  }
  async function browsePath(key: keyof ToolPaths) {
    try {
      const selected = await open({ directory: key !== 'apktoolPath', multiple: false });
      if (typeof selected === 'string') setPaths((current) => ({ ...current, [key]: selected }));
    } catch (e) {
      fail(e, 'Não foi possível abrir o seletor de pastas.');
    }
  }
  const visibleTabs = tabs.filter(([label]) => label.toLowerCase().includes(search.toLowerCase()));
  const indicators = extractIndicators(report?.strings ?? []);
  const risks = threatRules(report);

  return (
    <div className={`shell theme-${theme}`}>
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ScanSearch size={23} />
          </div>
          <div>
            <b>
              Sentinel<span>Lab</span>
            </b>
            <small>REVERSE ENGINEERING</small>
          </div>
        </div>
        <div className="active-sample">
          <span className={`sample-dot ${report ? 'ready' : ''}`} />
          <div>
            <small>AMOSTRA ATIVA</small>
            <b title={report?.name}>{report?.name ?? 'Nenhuma selecionada'}</b>
            {report && (
              <small>
                {report.kind} · {fmt(report.size)}
              </small>
            )}
          </div>
        </div>
        <div className="nav-label">ANÁLISE</div>
        <nav aria-label="Navegação principal">
          {tabs.map(([name, Icon]) => (
            <button
              className={`nav-item ${active === name ? 'selected' : ''}`}
              key={name}
              onClick={() => setActive(name)}
            >
              <Icon size={19} />
              <span>{name}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <button
            className={`nav-item ${active === 'Configurações' ? 'selected' : ''}`}
            onClick={() => setActive('Configurações')}
          >
            <Settings2 size={19} />
            <span>Configurações</span>
          </button>
          <div className="side-note">
            <LockKeyhole size={15} />
            <span>As amostras são processadas localmente.</span>
          </div>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div className="crumb">
            Sentinel Lab <ChevronRight size={14} /> <b>{active}</b>
          </div>
          <div className="top-actions">
            {searchOpen && (
              <input
                autoFocus
                className="quick-search"
                aria-label="Buscar seção"
                placeholder="Ir para…"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' && visibleTabs[0]) {
                    setActive(visibleTabs[0][0]);
                    setSearchOpen(false);
                    setSearch('');
                  }
                  if (event.key === 'Escape') {
                    setSearchOpen(false);
                    setSearch('');
                  }
                }}
              />
            )}
            <button
              className="icon-btn"
              title="Buscar seção"
              aria-label="Buscar seção"
              onClick={() => setSearchOpen((value) => !value)}
            >
              <Search size={19} />
            </button>
            <div className="notification-wrap">
              <button
                className="icon-btn"
                title="Notificações"
                aria-label="Notificações"
                onClick={() => setShowNotifications((value) => !value)}
              >
                <Bell size={19} />
                {logs.length > 0 && <i className="notification-dot" />}
              </button>
              {showNotifications && (
                <div className="notification-popover">
                  <b>Atividade recente</b>
                  {logs.slice(0, 5).map((entry) => (
                    <div className={`notification-item ${entry.kind}`} key={entry.id}>
                      <span>{entry.message}</span>
                      <small>{entry.time}</small>
                    </div>
                  ))}
                  {logs.length === 0 && <p>Sem notificações ainda.</p>}
                  <button
                    className="link-button"
                    onClick={() => {
                      setActive('Logs');
                      setShowNotifications(false);
                    }}
                  >
                    Abrir logs
                  </button>
                </div>
              )}
            </div>
            <button
              className="icon-btn"
              title="Configurações"
              aria-label="Configurações"
              onClick={() => setActive('Configurações')}
            >
              <Settings2 size={19} />
            </button>
          </div>
        </header>
        <div className="content">
          <div className="heading-row">
            <div>
              <div className="eyebrow">ANÁLISE LOCAL · SESSÃO PERSISTENTE</div>
              <h1>{active}</h1>
              <p className="subtitle">{pageDescriptions[active]}</p>
            </div>
            <button className="primary-btn" onClick={chooseArtifact} disabled={busy}>
              <Plus size={18} /> Nova amostra
            </button>
          </div>
          <input
            ref={input}
            type="file"
            hidden
            accept=".exe,.apk,.elf"
            onChange={(event) => void analyzeBrowserFile(event.target.files?.[0])}
          />
          {(error || busy) && (
            <div className={error ? 'error-box' : 'busy'} role={error ? 'alert' : 'status'}>
              {busy && <span className="spinner" />}
              {error || busyLabel}
            </div>
          )}
          {active === 'Visão geral' && (
            <Overview
              report={report}
              onNavigate={setActive}
              onChoose={chooseArtifact}
              indicators={indicators.length}
              risks={risks.length}
            />
          )}
          {active === 'Análise estática' && (
            <StaticPage report={report} onChoose={chooseArtifact} />
          )}
          {active === 'Descompilação' && (
            <DecompilePage
              report={report}
              decompilation={session.decompilation}
              jadx={session.jadx}
              apktool={session.apktool}
              onGhidra={decompileBinary}
              onJadx={() => runAndroidTool('jadx')}
              onApktool={() => runAndroidTool('apktool')}
              busy={busy}
            />
          )}
          {active === 'Ameaças' && (
            <ThreatPage report={report} risks={risks} onChoose={chooseArtifact} />
          )}
          {active === 'Rede' && (
            <NetworkPage report={report} indicators={indicators} onChoose={chooseArtifact} />
          )}
          {active === 'Comportamento' && <BehaviorPage />}
          {active === 'Relatórios' && (
            <ReportsPage
              session={session}
              onDownload={downloadReport}
              onNavigate={setActive}
              onChoose={chooseArtifact}
            />
          )}
          {active === 'Logs' && <LogsPage logs={logs} onClear={() => setLogs([])} />}
          {active === 'Configurações' && (
            <SettingsPage
              paths={paths}
              setPaths={setPaths}
              save={savePaths}
              browse={browsePath}
              theme={theme}
              setTheme={setTheme}
              onClear={clearHistory}
            />
          )}
        </div>
      </main>
    </div>
  );
}

function Overview({
  report,
  onNavigate,
  onChoose,
  indicators,
  risks,
}: {
  report: Report | null;
  onNavigate: (page: string) => void;
  onChoose: () => void;
  indicators: number;
  risks: number;
}) {
  return (
    <>
      <div className="stats">
        <Stat
          icon={<FileArchive />}
          label="Amostra ativa"
          value={report ? '1' : '0'}
          detail={report?.name ?? 'selecione um arquivo'}
        />
        <Stat
          icon={<ShieldAlert />}
          label="Regras suspeitas"
          value={String(risks)}
          detail="heurísticas locais"
        />
        <Stat
          icon={<Network />}
          label="Indicadores de rede"
          value={String(indicators)}
          detail="extraídos das strings"
        />
        <Stat
          icon={<HardDrive />}
          label="Tamanho"
          value={report ? fmt(report.size) : '—'}
          detail={report ? report.kind : 'sem amostra'}
        />
      </div>
      {report ? (
        <div className="panel current-artifact">
          <div className="panel-title">
            <Fingerprint size={19} /> Amostra compartilhada
          </div>
          <h2>{report.name}</h2>
          <p>
            {report.kind} · {fmt(report.size)} · SHA-256 <code>{report.sha256}</code>
          </p>
          <div className="action-links">
            {['Análise estática', 'Descompilação', 'Rede', 'Ameaças', 'Relatórios'].map((page) => (
              <button className="outline-btn" key={page} onClick={() => onNavigate(page)}>
                {page}
                <ChevronRight size={16} />
              </button>
            ))}
          </div>
        </div>
      ) : (
        <EmptyRoute onChoose={onChoose} />
      )}
      <div className="section-head modules-head">
        <div>
          <h2>Ferramentas</h2>
          <p>Todos os módulos leem a mesma amostra ativa.</p>
        </div>
      </div>
      <div className="modules">
        {tabs.slice(1, 7).map(([name, Icon]) => (
          <button className="module module-button" key={name} onClick={() => onNavigate(name)}>
            <div className="module-icon">
              <Icon size={20} />
            </div>
            <b>{name}</b>
            <p>{pageDescriptions[name]}</p>
            <span className="module-arrow">
              <ChevronRight size={18} />
            </span>
          </button>
        ))}
      </div>
    </>
  );
}
function StaticPage({ report, onChoose }: { report: Report | null; onChoose: () => void }) {
  if (!report) return <EmptyRoute onChoose={onChoose} />;
  return (
    <section className="panel route-panel">
      <div className="panel-title">
        <FileSearch size={19} /> Resultado da análise estática
      </div>
      <div className="detail">
        <span>Arquivo</span>
        <b>{report.name}</b>
      </div>
      <div className="detail">
        <span>Formato</span>
        <b>{report.kind}</b>
      </div>
      <div className="detail">
        <span>Tamanho</span>
        <b>{fmt(report.size)}</b>
      </div>
      <div className="detail">
        <span>Arquitetura</span>
        <b>{report.arch || 'Não identificada'}</b>
      </div>
      <div className="detail">
        <span>SHA-256</span>
        <code>{report.sha256}</code>
      </div>
      <h3>Observações</h3>
      {report.findings.map((finding) => (
        <div className="finding" key={finding}>
          <Check size={16} />
          {finding}
        </div>
      ))}
      <h3>Strings imprimíveis ({report.strings.length})</h3>
      {report.strings.length ? (
        <ul className="string-list">
          {report.strings.map((value, index) => (
            <li key={`${index}-${value}`}>
              <code>{value}</code>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">Nenhuma string ASCII retornada.</p>
      )}
    </section>
  );
}
function DecompilePage({
  report,
  decompilation,
  jadx,
  apktool,
  onGhidra,
  onJadx,
  onApktool,
  busy,
}: {
  report: Report | null;
  decompilation: Decompilation | null;
  jadx: LocalToolResult | null;
  apktool: LocalToolResult | null;
  onGhidra: () => void;
  onJadx: () => void;
  onApktool: () => void;
  busy: boolean;
}) {
  if (!report) return <EmptyRoute />;
  const isApk = report.kind === 'APK';
  return (
    <section className="route-page">
      <div className="selected-banner">
        <FileArchive size={20} />
        <div>
          <small>USANDO A MESMA AMOSTRA</small>
          <b>{report.name}</b>
        </div>
        <span>
          {report.kind} · {fmt(report.size)}
        </span>
      </div>
      <div className="integration-grid">
        {!isApk && (
          <div className="panel integration-card">
            <div className="panel-title">
              <FileCode2 size={19} /> Ghidra · PE / ELF
            </div>
            <p>
              Importa a amostra ativa no Ghidra Headless e exporta pseudocódigo. Nada é executado.
            </p>
            <button className="primary-btn" onClick={onGhidra} disabled={busy}>
              <FileCode2 size={17} />{' '}
              {decompilation ? 'Executar novamente' : 'Descompilar esta amostra'}
            </button>
            {decompilation && (
              <>
                <h3>
                  {decompilation.tool} · {decompilation.name}
                </h3>
                <pre className="decompilation-output">{decompilation.output}</pre>
              </>
            )}
          </div>
        )}
        {isApk && (
          <>
            <div className="panel integration-card">
              <div className="panel-title">
                <FileCode2 size={19} /> JADX · fontes Java
              </div>
              <p>Gera uma representação Java aproximada a partir do DEX do APK ativo.</p>
              <button className="primary-btn" onClick={onJadx} disabled={busy}>
                <FileCode2 size={17} /> Executar JADX no APK ativo
              </button>
              {jadx && <ToolResult result={jadx} />}
            </div>
            <div className="panel integration-card">
              <div className="panel-title">
                <FileArchive size={19} /> Apktool · recursos e Smali
              </div>
              <p>Decodifica Manifest, recursos e Smali do mesmo APK.</p>
              <button className="primary-btn" onClick={onApktool} disabled={busy}>
                <FileArchive size={17} /> Executar Apktool no APK ativo
              </button>
              {apktool && <ToolResult result={apktool} />}
            </div>
          </>
        )}
        {!isApk && !decompilation && (
          <p className="muted">
            Configure o caminho do Ghidra em Configurações. Erros completos aparecem acima e na aba
            Logs.
          </p>
        )}
      </div>
    </section>
  );
}
function ThreatPage({
  report,
  risks,
  onChoose,
}: {
  report: Report | null;
  risks: Array<{ title: string; severity: string }>;
  onChoose: () => void;
}) {
  if (!report) return <EmptyRoute onChoose={onChoose} />;
  return (
    <section className="route-page">
      <div className="selected-banner">
        <Bug size={20} />
        <div>
          <small>REGRAS LOCAIS APLICADAS A</small>
          <b>{report.name}</b>
        </div>
        <span>{risks.length} correspondências</span>
      </div>
      <div className="panel route-panel">
        <div className="panel-title">
          <ShieldAlert size={19} /> Triagem heurística
        </div>
        {risks.length ? (
          risks.map((risk) => (
            <div className="risk-row" key={risk.title}>
              <span className={`severity ${risk.severity.toLowerCase()}`}>{risk.severity}</span>
              <b>{risk.title}</b>
            </div>
          ))
        ) : (
          <p>Nenhuma correspondência das regras locais foi encontrada nas strings extraídas.</p>
        )}
        <p className="muted">
          Esta triagem procura padrões simples em strings. Não é mecanismo antivírus e pode gerar
          falsos positivos ou não detectar código ofuscado.
        </p>
      </div>
    </section>
  );
}
function NetworkPage({
  report,
  indicators,
  onChoose,
}: {
  report: Report | null;
  indicators: string[];
  onChoose: () => void;
}) {
  if (!report) return <EmptyRoute onChoose={onChoose} />;
  return (
    <section className="route-page">
      <div className="selected-banner">
        <Network size={20} />
        <div>
          <small>EXTRAÍDOS DA MESMA AMOSTRA</small>
          <b>{report.name}</b>
        </div>
        <span>{indicators.length} indicadores</span>
      </div>
      <div className="panel route-panel">
        <div className="panel-title">
          <Network size={19} /> URLs, domínios e endereços IP encontrados
        </div>
        {indicators.length ? (
          <ul className="indicator-list">
            {indicators.map((indicator) => (
              <li key={indicator}>
                <code>{indicator}</code>
                <button
                  className="link-button"
                  onClick={() => void navigator.clipboard?.writeText(indicator)}
                >
                  Copiar
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p>
            Nenhum indicador textual reconhecido nas strings da amostra. Captura e análise PCAP
            ainda não estão disponíveis.
          </p>
        )}
      </div>
    </section>
  );
}
function BehaviorPage() {
  return (
    <section className="panel route-panel">
      <div className="panel-title">
        <Activity size={19} /> Execução dinâmica
      </div>
      <p>
        O app não executa amostras. Para habilitar esta área com segurança ainda é necessário
        implementar e validar uma integração de isolamento WSL2 ou VM, controles de rede e limpeza
        de snapshots.
      </p>
      <p className="muted">
        Esta área está explicitamente indisponível; selecionar esta aba não inicia nenhum processo.
      </p>
    </section>
  );
}
function ReportsPage({
  session,
  onDownload,
  onNavigate,
  onChoose,
}: {
  session: SavedSession;
  onDownload: () => void;
  onNavigate: (page: string) => void;
  onChoose: () => void;
}) {
  if (!session.report) return <EmptyRoute onChoose={onChoose} />;
  const items = [
    session.decompilation && 'Descompilação Ghidra',
    session.jadx && 'Saída JADX',
    session.apktool && 'Saída Apktool',
  ].filter(Boolean);
  return (
    <section className="panel route-panel">
      <div className="report-head">
        <div>
          <div className="panel-title">
            <Archive size={19} /> Relatório da amostra
          </div>
          <h2>{session.report.name}</h2>
        </div>
        <button className="primary-btn" onClick={onDownload}>
          <Upload size={17} /> Exportar JSON
        </button>
      </div>
      <p>
        {session.report.kind} · {fmt(session.report.size)} · {session.report.findings.length}{' '}
        observações · {session.report.strings.length} strings
      </p>
      <button
        className="report-link"
        aria-label="Abrir análise estática do relatório"
        onClick={() => onNavigate('Análise estática')}
      >
        <FileSearch size={17} /> Análise estática <ChevronRight size={17} />
      </button>
      {items.map((item) => (
        <button className="report-link" key={item} onClick={() => onNavigate('Descompilação')}>
          <FileCode2 size={17} />
          {item}
          <ChevronRight size={17} />
        </button>
      ))}
      {!items.length && (
        <p className="muted">As saídas das ferramentas executadas nesta amostra aparecerão aqui.</p>
      )}
    </section>
  );
}
function SettingsPage({
  paths,
  setPaths,
  save,
  browse,
  theme,
  setTheme,
  onClear,
}: {
  paths: ToolPaths;
  setPaths: (paths: ToolPaths) => void;
  save: (paths: ToolPaths) => void;
  browse: (key: keyof ToolPaths) => void;
  theme: 'dark' | 'light';
  setTheme: (theme: 'dark' | 'light') => void;
  onClear: () => void;
}) {
  const fields: Array<[keyof ToolPaths, string, string, boolean]> = [
    ['javaHome', 'JAVA_HOME', 'Pasta do JDK; deve conter bin\\java.exe.', true],
    [
      'ghidraHome',
      'GHIDRA_HOME',
      'Pasta raiz extraída; deve conter support\\analyzeHeadless.bat.',
      true,
    ],
    ['jadxHome', 'JADX_HOME', 'Pasta jadx-gui; o app encontra o JAR CLI em app\\.', true],
    ['apktoolPath', 'APKTOOL_PATH', 'Caminho do apktool.bat ou pasta que o contém.', false],
  ];
  return (
    <section className="settings-page">
      <div className="panel settings-panel">
        <div className="panel-title">
          <Settings2 size={19} /> Caminhos das ferramentas
        </div>
        <p>
          Os caminhos ficam salvos nesta máquina e são enviados ao comando correspondente. Se deixar
          vazio, o app usa a variável de ambiente do Windows/PATH.
        </p>
        {fields.map(([key, label, help, directory]) => (
          <label className="setting-field" key={key}>
            <span>{label}</span>
            <small>{help}</small>
            <div>
              <input
                aria-label={label}
                value={paths[key]}
                placeholder="Usar variável de ambiente / PATH"
                onChange={(event) => setPaths({ ...paths, [key]: event.target.value })}
              />
              <button className="outline-btn" onClick={() => browse(key)}>
                {directory ? 'Escolher pasta' : 'Escolher arquivo'}
              </button>
            </div>
          </label>
        ))}
        <button className="primary-btn" onClick={() => save(paths)}>
          <Check size={17} /> Salvar caminhos
        </button>
      </div>
      <div className="panel settings-panel">
        <div className="panel-title">
          <ListChecks size={19} /> Aparência
        </div>
        <label className="setting-field" htmlFor="theme-select">
          <span>Tema</span>
          <small>Aplica imediatamente e permanece salvo para a próxima abertura.</small>
          <div>
            <select
              id="theme-select"
              aria-label="Tema"
              value={theme}
              onChange={(event) => setTheme(event.target.value as 'dark' | 'light')}
            >
              <option value="dark">Escuro</option>
              <option value="light">Claro</option>
            </select>
          </div>
        </label>
      </div>
      <div className="panel settings-panel danger-panel">
        <div className="panel-title">
          <Trash2 size={19} /> Dados locais
        </div>
        <p>
          Apaga a amostra ativa, o histórico e as saídas JADX/Apktool gravadas na pasta local do
          app. O arquivo original analisado não é removido.
        </p>
        <button className="danger-btn" onClick={() => void onClear()}>
          <Trash2 size={17} /> Limpar histórico e voltar ao início
        </button>
      </div>
      <div className="panel settings-panel">
        <div className="panel-title">
          <CircleHelp size={19} /> Integrações ainda indisponíveis
        </div>
        <p>
          “Abrir com o Windows”, bandeja de sistema, análise dinâmica em sandbox e importação PCAP
          exigem integração nativa adicional. Não estão ligados nesta versão e não são simulados
          aqui.
        </p>
      </div>
    </section>
  );
}
function LogsPage({ logs, onClear }: { logs: LogEntry[]; onClear: () => void }) {
  return (
    <section className="panel route-panel">
      <div className="report-head">
        <div>
          <div className="panel-title">
            <History size={19} /> Logs da aplicação
          </div>
          <p>Erros completos de comandos Tauri e conclusão de análises.</p>
        </div>
        <button className="outline-btn" onClick={onClear}>
          <Trash2 size={16} /> Limpar logs
        </button>
      </div>
      {logs.length ? (
        logs.map((entry) => (
          <div className={`log-row ${entry.kind}`} key={entry.id}>
            <span>
              {entry.kind === 'error' ? 'ERRO' : entry.kind === 'success' ? 'OK' : 'INFO'}
            </span>
            <div>
              <b>{entry.message}</b>
              <small>{entry.time}</small>
            </div>
          </div>
        ))
      ) : (
        <p>Nenhum evento registrado nesta sessão.</p>
      )}
    </section>
  );
}
function ToolResult({ result }: { result: LocalToolResult }) {
  return (
    <div className="tool-result">
      <b>
        {result.name} · {result.tool}
      </b>
      <p>
        {result.file_count} arquivos · {fmt(result.total_bytes)}
      </p>
      <div className="detail">
        <span>Pasta de saída</span>
        <code>{result.output_dir}</code>
      </div>
      <ul className="string-list">
        {result.files.map((name) => (
          <li key={name}>
            <code>{name}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}
function EmptyRoute({ onChoose }: { onChoose?: () => void }) {
  return (
    <div className="empty route-empty">
      <div className="empty-icon">
        <FolderOpen size={26} />
      </div>
      <b>Nenhuma amostra ativa</b>
      <p>Selecione uma vez. Os módulos usarão o mesmo arquivo sem pedir para reescanear.</p>
      {onChoose && (
        <button className="outline-btn" onClick={onChoose}>
          <Upload size={17} /> Selecionar amostra
        </button>
      )}
    </div>
  );
}
function Stat({
  icon,
  label,
  value,
  detail,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  detail: string;
}) {
  return (
    <div className="stat">
      <div className="stat-top">
        <span>{label}</span>
        <div>{icon}</div>
      </div>
      <strong>{value}</strong>
      <small>{detail}</small>
    </div>
  );
}
