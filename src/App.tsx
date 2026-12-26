import { useRef, useState } from 'react';
import {
  Activity,
  Archive,
  BadgeCheck,
  Bug,
  ChevronDown,
  CircleHelp,
  Clock3,
  Cpu,
  FileArchive,
  FileCode2,
  FileSearch,
  Fingerprint,
  FlaskConical,
  FolderOpen,
  Gauge,
  HardDrive,
  LockKeyhole,
  Network,
  Plus,
  ScanSearch,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Upload,
  X,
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
const tabs = [
  ['Visão geral', Gauge],
  ['Análise estática', FileSearch],
  ['Descompilação', FileCode2],
  ['Comportamento', Activity],
  ['Rede', Network],
  ['Ameaças', Bug],
  ['Relatórios', Archive],
] as const;
const modules: Array<[LucideIcon, string, string, string]> = [
  [FileSearch, 'Estática', 'Hashes, cabeçalhos, strings e indicadores locais.', 'Inicial'],
  [FileCode2, 'Descompilação', 'Pseudocódigo local para PE/ELF com Ghidra.', 'Ghidra'],
  [FlaskConical, 'Comportamento', 'Execução isolada via sandbox WSL2.', 'Desativado'],
  [Network, 'Rede', 'Captura e revisão de indicadores de rede.', 'Planejado'],
  [Bug, 'Ameaças', 'Triagem local sem submeter amostras.', 'Planejado'],
  [Cpu, 'Desempenho', 'Processamento local no núcleo Rust.', 'Em desenvolvimento'],
];
function fmt(n: number) {
  return n < 1024
    ? `${n} B`
    : n < 1048576
      ? `${(n / 1024).toFixed(1)} KB`
      : `${(n / 1048576).toFixed(2)} MB`;
}
export default function App() {
  const [active, setActive] = useState('Visão geral'),
    [file, setFile] = useState<Report | null>(null),
    [decompilation, setDecompilation] = useState<Decompilation | null>(null),
    [jadxResult, setJadxResult] = useState<LocalToolResult | null>(null),
    [apktoolResult, setApktoolResult] = useState<LocalToolResult | null>(null),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [noticeVisible, setNoticeVisible] = useState(true);
  const input = useRef<HTMLInputElement>(null);
  async function analyze(f?: File) {
    if (!f) return;
    setError('');
    setBusy(true);
    try {
      setFile(await analyzeArtifact(f));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Não foi possível ler o arquivo local.');
    } finally {
      setBusy(false);
    }
  }
  async function chooseArtifact() {
    if (!isTauri()) {
      input.current?.click();
      return;
    }
    setError('');
    setBusy(true);
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: 'Artefatos', extensions: ['exe', 'apk', 'elf'] }],
      });
      if (typeof selected === 'string') {
        setFile(await invoke<Report>('analyze_path', { path: selected }));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Não foi possível analisar o arquivo local.');
    } finally {
      setBusy(false);
    }
  }
  async function decompileBinary() {
    if (!isTauri()) {
      setError('A descompilação com Ghidra só está disponível na janela desktop.');
      return;
    }
    setError('');
    setDecompilation(null);
    setBusy(true);
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: 'Executáveis PE/ELF', extensions: ['exe', 'elf'] }],
      });
      if (typeof selected === 'string') {
        setDecompilation(await invoke<Decompilation>('decompile_path', { path: selected }));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'A descompilação local falhou.');
    } finally {
      setBusy(false);
    }
  }
  async function runAndroidTool(tool: 'jadx' | 'apktool') {
    if (!isTauri()) {
      setError('A análise de APK com ferramentas locais só funciona na janela desktop.');
      return;
    }
    setError('');
    if (tool === 'jadx') setJadxResult(null);
    else setApktoolResult(null);
    setBusy(true);
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: 'Aplicativo Android', extensions: ['apk'] }],
      });
      if (typeof selected === 'string') {
        const result = await invoke<LocalToolResult>(
          tool === 'jadx' ? 'decompile_apk_jadx' : 'decode_apktool',
          { path: selected },
        );
        if (tool === 'jadx') setJadxResult(result);
        else setApktoolResult(result);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : `A execução de ${tool} falhou.`);
    } finally {
      setBusy(false);
    }
  }
  function downloadReport() {
    if (!file) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' }),
    );
    const link = document.createElement('a');
    link.href = url;
    link.download = `${file.name}.analysis.json`;
    link.click();
    URL.revokeObjectURL(url);
  }
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ScanSearch size={21} />
          </div>
          <div>
            <b>
              Sentinel<span>Lab</span>
            </b>
            <small>RESEARCH WORKBENCH</small>
          </div>
        </div>
        <div className="workspace">
          <div className="ws-dot" />
          <div>
            <b>Workspace local</b>
            <small>Somente neste dispositivo</small>
          </div>
          <ChevronDown size={14} />
        </div>
        <div className="nav-label">WORKSPACE</div>
        <nav>
          {tabs.map(([name, Icon]) => (
            <button
              className={`nav-item ${active === name ? 'selected' : ''}`}
              key={name}
              onClick={() => setActive(name)}
            >
              <Icon size={17} />
              <span>{name}</span>
              {name === 'Ameaças' && <i className="nav-count">0</i>}
            </button>
          ))}
        </nav>
        <div className="nav-label tools-label">FERRAMENTAS</div>
        <button className="nav-item" onClick={() => setActive('Configurações')}>
          <Settings2 size={17} />
          <span>Configurações</span>
        </button>
        <div className="side-bottom">
          <div className="local-card">
            <div className="local-head">
              <LockKeyhole size={15} />
              <b>Modo isolado</b>
              <span className="live-dot" />
            </div>
            <p>Arquivos analisados permanecem no seu dispositivo.</p>
            <div className="local-foot">
              <span>
                <i className="green-dot" /> OFFLINE
              </span>
              <span>v0.1.0</span>
            </div>
          </div>
          <div className="profile">
            <div className="avatar">SL</div>
            <div>
              <b>Analista local</b>
              <small>Workspace pessoal</small>
            </div>
            <CircleHelp size={17} />
          </div>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div className="crumb">
            Workspace <span>/</span> <b>{active}</b>
          </div>
          <div className="top-actions">
            <div className="status-pill">
              <i className="green-dot" /> ANÁLISE LOCAL
            </div>
            <button className="icon-btn" title="Busca ainda não implementada" disabled>
              <Search size={17} />
            </button>
            <button className="icon-btn" title="Filtros ainda não implementados" disabled>
              <SlidersHorizontal size={17} />
            </button>
          </div>
        </header>
        <div className="content">
          <div className="heading-row">
            <div>
              <div className="eyebrow">LABORATÓRIO DE ANÁLISE LOCAL</div>
              <h1>{active}</h1>
              <p className="subtitle">{pageSubtitle(active)}</p>
            </div>
            <button className="primary-btn" onClick={chooseArtifact}>
              <Plus size={17} /> Nova análise
            </button>
            <input
              ref={input}
              type="file"
              hidden
              accept=".exe,.apk,.elf"
              onChange={(e) => analyze(e.target.files?.[0])}
            />
          </div>
          {error && <div className="error-box">{error}</div>}
          {busy && <div className="busy">Preparando inspeção local…</div>}
          {active === 'Visão geral' ? (
            <>
              {noticeVisible && (
                <div className="notice">
                  <div className="notice-icon">
                    <ShieldCheck size={18} />
                  </div>
                  <div>
                    <b>Análises executadas localmente</b>
                    <p>
                      Os arquivos não são enviados para serviços externos. A análise dinâmica
                      permanece desativada até configurar um sandbox isolado.
                    </p>
                  </div>
                  <button onClick={() => setActive('Configurações')}>
                    Configurar sandbox <span>→</span>
                  </button>
                  <button
                    className="notice-x"
                    aria-label="Fechar aviso"
                    onClick={() => setNoticeVisible(false)}
                  >
                    <X size={16} />
                  </button>
                </div>
              )}
              <div className="stats">
                <Stat
                  icon={<FileArchive />}
                  label="Artefatos analisados"
                  value={file ? '1' : '0'}
                  detail="nesta sessão"
                />
                <Stat
                  icon={<ShieldAlert />}
                  label="Achados"
                  value="0"
                  detail="triagem não executada"
                />
                <Stat
                  icon={<Clock3 />}
                  label="Última atividade"
                  value={file ? 'Agora' : '—'}
                  detail={file ? 'inspeção local' : 'aguardando artefato'}
                />
                <Stat
                  icon={<HardDrive />}
                  label="Armazenamento"
                  value={file ? fmt(file.size) : '0 B'}
                  detail="dados locais"
                />
              </div>
              <div className="section-head">
                <div>
                  <h2>Artefatos recentes</h2>
                  <p>Histórico desta sessão de trabalho</p>
                </div>
                <button className="text-button" onClick={() => setActive('Relatórios')}>
                  Abrir relatórios <span>→</span>
                </button>
              </div>
              <div className="artifact-card">
                {file ? (
                  <div className="file-row">
                    <div className="file-type">
                      <FileCode2 size={19} />
                    </div>
                    <div className="file-name">
                      <b>{file.name}</b>
                      <small>
                        {file.kind} · {fmt(file.size)} · SHA-256 {file.sha256.slice(0, 16)}…
                      </small>
                    </div>
                    <span className="badge">
                      <i className="green-dot" /> INSPECIONADO
                    </span>
                    <span className="badge-note">Sessão atual</span>
                  </div>
                ) : (
                  <div className="empty">
                    <div className="empty-icon">
                      <FolderOpen size={24} />
                    </div>
                    <b>Nenhum artefato analisado ainda</b>
                    <p>Adicione um executável ou APK para iniciar uma inspeção estática local.</p>
                    <button className="outline-btn" onClick={chooseArtifact}>
                      <Upload size={15} /> Selecionar arquivo
                    </button>
                  </div>
                )}
              </div>
              {file && (
                <div className="details-grid">
                  <div className="panel">
                    <div className="panel-title">
                      <Fingerprint size={16} /> Resumo do artefato
                    </div>
                    <div className="detail">
                      <span>Formato</span>
                      <b>{file.kind}</b>
                    </div>
                    <div className="detail">
                      <span>Arquitetura</span>
                      <b>{file.arch || '—'}</b>
                    </div>
                    <div className="detail">
                      <span>SHA-256</span>
                      <code>{file.sha256}</code>
                    </div>
                  </div>
                  <div className="panel">
                    <div className="panel-title">
                      <BadgeCheck size={16} /> Inspeção inicial
                    </div>
                    {file.findings.map((x, i) => (
                      <div className="finding" key={i}>
                        <span className="check">✓</span>
                        {x}
                      </div>
                    ))}
                    <small className="disclaimer">
                      Triagem técnica, não certificação de segurança.
                    </small>
                  </div>
                </div>
              )}
              <div className="section-head modules-head">
                <div>
                  <h2>Módulos de análise</h2>
                  <p>Capacidades disponíveis nesta versão</p>
                </div>
              </div>
              <div className="modules">
                {modules.map(([Icon, title, desc, status]) => (
                  <div className="module" key={title}>
                    <div className="module-icon">
                      <Icon size={18} />
                    </div>
                    <span className="module-status">{status}</span>
                    <b>{title}</b>
                    <p>{desc}</p>
                  </div>
                ))}
              </div>
              <footer>
                <span>
                  <LockKeyhole size={13} /> 100% local · nenhum upload
                </span>
                <span>
                  <Terminal size={13} /> Sentinel Lab · versão inicial
                </span>
              </footer>
            </>
          ) : (
            <FeaturePage
              active={active}
              file={file}
              onAnalyze={chooseArtifact}
              onDecompile={decompileBinary}
              onJadx={() => runAndroidTool('jadx')}
              onApktool={() => runAndroidTool('apktool')}
              onSettings={() => setActive('Configurações')}
              onDownload={downloadReport}
              decompilation={decompilation}
              jadxResult={jadxResult}
              apktoolResult={apktoolResult}
            />
          )}
        </div>
      </main>
    </div>
  );
}
function pageSubtitle(page: string) {
  const subtitles: Record<string, string> = {
    'Visão geral': 'Acompanhe a sessão e inicie uma inspeção local.',
    'Análise estática': 'Inspeção local básica de formato, hash e strings.',
    Descompilação: 'Descompilação local PE/ELF com Ghidra Headless.',
    Comportamento: 'Execução dinâmica permanece desativada sem sandbox isolado.',
    Rede: 'Análise de tráfego ainda não está implementada.',
    Ameaças: 'Triagem inicial sem veredito automático de malware.',
    Relatórios: 'Consulte ou exporte o resultado da sessão atual.',
    Configurações: 'Limites e políticas locais desta versão.',
  };
  return subtitles[page] ?? 'Área ainda não implementada.';
}
function FeaturePage({
  active,
  file,
  onAnalyze,
  onDecompile,
  onJadx,
  onApktool,
  onSettings,
  onDownload,
  decompilation,
  jadxResult,
  apktoolResult,
}: {
  active: string;
  file: Report | null;
  onAnalyze: () => void;
  onDecompile: () => void;
  onJadx: () => void;
  onApktool: () => void;
  onSettings: () => void;
  onDownload: () => void;
  decompilation: Decompilation | null;
  jadxResult: LocalToolResult | null;
  apktoolResult: LocalToolResult | null;
}) {
  const descriptions: Record<string, { icon: LucideIcon; status: string; text: string }> = {
    Comportamento: {
      icon: Activity,
      status: 'Desativado',
      text: 'O Sentinel Lab não executa amostras nesta versão. Não há integração ativa com WSL2, VM ou emulador Android.',
    },
    Rede: {
      icon: Network,
      status: 'Planejado',
      text: 'Importação de PCAP, extração de indicadores e visualização de conexões ainda não estão disponíveis.',
    },
  };
  if (active === 'Descompilação') {
    return (
      <section className="route-page" aria-label="Descompilação">
        <div className="route-toolbar">
          <div>
            <h2>Ghidra para PE e ELF</h2>
            <p>Importa o binário no Ghidra Headless e exporta pseudocódigo localmente.</p>
          </div>
          <button className="primary-btn" onClick={onDecompile}>
            <FileCode2 size={16} /> Executar descompilação
          </button>
        </div>
        {decompilation ? (
          <div className="panel route-panel decompilation-panel">
            <div className="panel-title">
              <FileCode2 size={16} /> {decompilation.name} · {decompilation.kind} ·{' '}
              {decompilation.tool}
            </div>
            <pre className="decompilation-output">{decompilation.output}</pre>
          </div>
        ) : (
          <div className="panel feature-card">
            <div className="module-icon">
              <FileCode2 size={20} />
            </div>
            <span className="module-status">Ghidra local</span>
            <h2>Pseudocódigo de funções</h2>
            <p>
              Escolha um executável PE ou ELF. O Sentinel Lab chama `analyzeHeadless`, limita a
              execução a 11 minutos e o resultado exportado a 1 MiB. Nenhuma amostra é executada.
            </p>
            <p className="muted">
              Requer Ghidra instalado, JDK compatível e GHIDRA_HOME apontando para a pasta extraída.
              O Ghidra 12.2 requer JDK 25.
            </p>
          </div>
        )}
        <div className="integration-grid">
          <div className="panel integration-card">
            <div className="panel-title">
              <FileCode2 size={16} /> Android · JADX
            </div>
            <p>Gera fontes Java aproximadas e recursos extraídos do APK.</p>
            <button className="outline-btn" onClick={onJadx}>
              Selecionar APK e executar JADX
            </button>
            <p className="muted">Configure JADX_HOME para a pasta extraída do JADX.</p>
            {jadxResult && <ToolResult result={jadxResult} />}
          </div>
          <div className="panel integration-card">
            <div className="panel-title">
              <FileArchive size={16} /> Android · Apktool
            </div>
            <p>Decodifica recursos, AndroidManifest e Smali para inspeção local.</p>
            <button className="outline-btn" onClick={onApktool}>
              Selecionar APK e executar Apktool
            </button>
            <p className="muted">
              Configure APKTOOL_PATH para apktool.bat (Windows) ou apktool (Linux).
            </p>
            {apktoolResult && <ToolResult result={apktoolResult} />}
          </div>
        </div>
      </section>
    );
  }
  if (active === 'Análise estática' || active === 'Ameaças') {
    return (
      <section className="route-page" aria-label={active}>
        <div className="route-toolbar">
          <div>
            <h2>{active === 'Ameaças' ? 'Resultado de triagem' : 'Artefato inspecionado'}</h2>
            <p>
              {active === 'Ameaças'
                ? 'Sem classificação automática de risco.'
                : 'O arquivo é processado localmente e não é executado.'}
            </p>
          </div>
          <button className="primary-btn" onClick={onAnalyze}>
            <Plus size={16} /> Nova análise
          </button>
        </div>
        {file ? (
          <div className="panel route-panel">
            <div className="panel-title">
              <Fingerprint size={16} /> {file.name}
            </div>
            <div className="detail">
              <span>Formato</span>
              <b>{file.kind}</b>
            </div>
            <div className="detail">
              <span>Tamanho</span>
              <b>{fmt(file.size)}</b>
            </div>
            <div className="detail">
              <span>Arquitetura</span>
              <b>{file.arch || 'Não identificada'}</b>
            </div>
            <div className="detail">
              <span>SHA-256</span>
              <code>{file.sha256}</code>
            </div>
            <h3>Observações da inspeção</h3>
            {file.findings.map((finding, index) => (
              <div className="finding" key={`${finding}-${index}`}>
                {finding}
              </div>
            ))}
            {active === 'Análise estática' && (
              <>
                <h3>Strings extraídas ({file.strings.length})</h3>
                {file.strings.length ? (
                  <ul className="string-list">
                    {file.strings.slice(0, 100).map((value, index) => (
                      <li key={`${index}-${value}`}>
                        <code>{value}</code>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="muted">Nenhuma string ASCII retornada pelo analisador.</p>
                )}
              </>
            )}
          </div>
        ) : (
          <EmptyRoute
            onAnalyze={onAnalyze}
            text="Selecione um arquivo para ver os dados desta área."
          />
        )}
      </section>
    );
  }
  if (active === 'Relatórios') {
    return (
      <section className="route-page" aria-label="Relatórios">
        <div className="route-toolbar">
          <div>
            <h2>Relatório da sessão</h2>
            <p>O relatório existe apenas enquanto esta janela está aberta.</p>
          </div>
          {file && (
            <button className="outline-btn" onClick={onDownload}>
              <Archive size={15} /> Baixar JSON
            </button>
          )}
        </div>
        {file ? (
          <div className="panel route-panel">
            <div className="panel-title">
              <Archive size={16} /> {file.name}
            </div>
            <p>
              Formato: {file.kind} · Tamanho: {fmt(file.size)}
            </p>
            <p>
              SHA-256: <code>{file.sha256}</code>
            </p>
            <p>
              {file.findings.length} observações · {file.strings.length} strings
            </p>
            <button className="text-button" onClick={onDownload}>
              Exportar relatório JSON →
            </button>
          </div>
        ) : (
          <EmptyRoute
            onAnalyze={onAnalyze}
            text="Faça uma inspeção para gerar um relatório exportável."
          />
        )}
      </section>
    );
  }
  if (active === 'Configurações') {
    return (
      <section className="route-page" aria-label="Configurações">
        <h2>Políticas desta versão</h2>
        <div className="settings-grid">
          <div className="panel">
            <div className="panel-title">
              <LockKeyhole size={16} /> Privacidade
            </div>
            <p>
              O app não envia artefatos a serviços externos. Não há banco de dados nesta versão;
              resultados ficam somente na memória da sessão.
            </p>
          </div>
          <div className="panel">
            <div className="panel-title">
              <HardDrive size={16} /> Limites
            </div>
            <p>Limite atual de entrada: 64 MiB por arquivo. A leitura é local e limitada.</p>
          </div>
          <div className="panel">
            <div className="panel-title">
              <ShieldAlert size={16} /> Execução dinâmica
            </div>
            <p>Desativada. Nenhuma amostra é executada ou isolada pelo app nesta versão.</p>
          </div>
        </div>
      </section>
    );
  }
  const item = descriptions[active as keyof typeof descriptions];
  const Icon = item.icon;
  return (
    <section className="route-page" aria-label={active}>
      <div className="panel feature-card">
        <div className="module-icon">
          <Icon size={20} />
        </div>
        <span className="module-status">{item.status}</span>
        <h2>{active}</h2>
        <p>{item.text}</p>
        {active === 'Comportamento' && (
          <button className="outline-btn" onClick={onSettings}>
            Ver limites de segurança
          </button>
        )}
      </div>
    </section>
  );
}
function ToolResult({ result }: { result: LocalToolResult }) {
  return (
    <div className="tool-result">
      <b>{result.name}</b>
      <p>
        {result.file_count} arquivos · {fmt(result.total_bytes)} processados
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
function EmptyRoute({ onAnalyze, text }: { onAnalyze: () => void; text: string }) {
  return (
    <div className="empty route-empty">
      <div className="empty-icon">
        <FolderOpen size={24} />
      </div>
      <b>Nenhum artefato nesta sessão</b>
      <p>{text}</p>
      <button className="outline-btn" onClick={onAnalyze}>
        <Upload size={15} /> Selecionar arquivo
      </button>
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
