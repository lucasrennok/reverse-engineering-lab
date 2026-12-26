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
  [FileCode2, 'Descompilação', 'Integração futura com ferramentas locais.', 'Planejado'],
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
    [busy, setBusy] = useState(false),
    [error, setError] = useState('');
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
              <i className="green-dot" /> AMBIENTE SEGURO
            </div>
            <button className="icon-btn" title="Busca">
              <Search size={17} />
            </button>
            <button className="icon-btn" title="Filtros">
              <SlidersHorizontal size={17} />
            </button>
          </div>
        </header>
        <div className="content">
          <div className="heading-row">
            <div>
              <div className="eyebrow">LABORATÓRIO DE ANÁLISE LOCAL</div>
              <h1>{active}</h1>
              <p className="subtitle">Inspecione artefatos em um ambiente local controlado.</p>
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
          <div className="notice">
            <div className="notice-icon">
              <ShieldCheck size={18} />
            </div>
            <div>
              <b>Análises executadas localmente</b>
              <p>
                Os arquivos não são enviados para serviços externos. A análise dinâmica permanece
                desativada até configurar um sandbox isolado.
              </p>
            </div>
            <button onClick={() => setActive('Configurações')}>
              Configurar sandbox <span>→</span>
            </button>
            <X size={16} className="notice-x" />
          </div>
          <div className="stats">
            <Stat
              icon={<FileArchive />}
              label="Artefatos analisados"
              value={file ? '1' : '0'}
              detail="nesta sessão"
            />
            <Stat icon={<ShieldAlert />} label="Achados" value="0" detail="triagem não executada" />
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
            <button className="text-button">
              Ver todos <span>→</span>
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
                <button className="more">···</button>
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
          {error && <div className="error-box">{error}</div>}
          {busy && <div className="busy">Preparando inspeção local…</div>}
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
        </div>
      </main>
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
