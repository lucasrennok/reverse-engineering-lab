import { isTauri } from '@tauri-apps/api/core';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import {
  ArrowLeft,
  ArrowRight,
  Binary,
  Boxes,
  Braces,
  CircleAlert,
  CircleCheck,
  FileText,
  FolderOpen,
  FolderSearch,
  GitCompareArrows,
  House,
  ListChecks,
  Package,
  PencilLine,
  Plug,
  ScrollText,
  Search as SearchIcon,
  Settings,
  TextQuote,
  TriangleAlert,
  X,
  type LucideIcon,
} from 'lucide-react';
import { Component, useEffect, useState, type ErrorInfo, type ReactNode } from 'react';
import { call } from './api';
import { bytes, count } from './format';
import { SAMPLE_PAGES, useApp } from './store';
import type { Page, Sample } from './types';
import { SavePatched, Spinner } from './ui/common';
import { FileMap } from './ui/FileMap';
import { Search } from './ui/Search';
import { Batch } from './pages/Batch';
import { Bytes } from './pages/Bytes';
import { Changes } from './pages/Changes';
import { Code } from './pages/Code';
import { Compare } from './pages/Compare';
import { Errors } from './pages/Errors';
import { Home } from './pages/Home';
import { Imports } from './pages/Imports';
import { PackagePage } from './pages/Package';
import { Report } from './pages/Report';
import { Rules } from './pages/Rules';
import { SettingsPage } from './pages/Settings';
import { Summary } from './pages/Summary';
import { Tasks } from './pages/Tasks';
import { Texts } from './pages/Texts';

type Entry = { page: Page; name: string; icon: LucideIcon; badge?: (sample: Sample) => number };

const SAMPLE_NAV: Entry[] = [
  { page: 'resumo', name: 'Resumo', icon: Boxes },
  { page: 'codigo', name: 'Código', icon: Braces, badge: (s) => s.counts.functions },
  { page: 'textos', name: 'Textos', icon: TextQuote, badge: (s) => s.counts.strings },
  { page: 'importacoes', name: 'Importações', icon: Plug, badge: (s) => s.counts.imports },
  { page: 'pacote', name: 'Pacote', icon: Package, badge: (s) => s.counts.entries },
  { page: 'bytes', name: 'Bytes', icon: Binary },
  { page: 'comparar', name: 'Comparar', icon: GitCompareArrows },
  { page: 'alteracoes', name: 'Alterações', icon: PencilLine },
  { page: 'relatorio', name: 'Relatório', icon: FileText },
];

/** Só mostra páginas que têm o que mostrar para o tipo de arquivo aberto. */
export function useful(entry: Page, sample: Sample): boolean {
  if (entry === 'pacote') return sample.counts.entries > 0;
  if (entry === 'importacoes') return sample.counts.imports + sample.counts.exports > 0;
  if (entry === 'codigo') return sample.counts.functions > 0 || sample.tools.length > 0;
  if (entry === 'alteracoes') return sample.patches + sample.edits.length > 0;
  return true;
}

/** Um erro de desenho em uma página não derruba o resto do app. */
class Guard extends Component<{ children: ReactNode }, { problem: Error | null }> {
  state = { problem: null as Error | null };
  static getDerivedStateFromError(problem: Error) {
    return { problem };
  }
  componentDidCatch(problem: Error, info: ErrorInfo) {
    void call('reportProblem', {
      text: `A página falhou: ${problem.message}`,
      detail: `${problem.stack ?? ''}\n${info.componentStack ?? ''}`,
    }).catch(() => {});
  }
  render() {
    if (!this.state.problem) return this.props.children;
    return (
      <div className="empty">
        <TriangleAlert size={28} strokeWidth={1.5} />
        <strong>Esta página encontrou um erro</strong>
        <p>{this.state.problem.message}</p>
        <button onClick={() => this.setState({ problem: null })}>Tentar de novo</button>
      </div>
    );
  }
}

export default function App() {
  const app = useApp();
  const { settings, sample, place, go, back, forward, choose, openSample } = app;
  const [searching, setSearching] = useState(false);
  const [dropping, setDropping] = useState(false);

  useEffect(() => {
    const system = window.matchMedia?.('(prefers-color-scheme: light)');
    const apply = () => {
      const light = settings.theme === 'light' || (settings.theme === 'system' && system?.matches);
      document.documentElement.dataset.theme = light ? 'light' : 'dark';
    };
    apply();
    document.documentElement.style.setProperty('--code-size', `${settings.codeSize}px`);
    system?.addEventListener('change', apply);
    return () => system?.removeEventListener('change', apply);
  }, [settings.theme, settings.codeSize]);

  useEffect(() => {
    const keys = (event: KeyboardEvent) => {
      const control = event.ctrlKey || event.metaKey;
      const key = event.key.toLowerCase();
      if (control && (key === 'k' || key === 'p')) {
        event.preventDefault();
        setSearching(true);
      } else if (control && key === 'o') {
        event.preventDefault();
        void choose();
      } else if (event.altKey && event.key === 'ArrowLeft') {
        event.preventDefault();
        back();
      } else if (event.altKey && event.key === 'ArrowRight') {
        event.preventDefault();
        forward();
      }
    };
    // Botões laterais do mouse, como no navegador.
    const mouse = (event: MouseEvent) => {
      if (event.button === 3) back();
      if (event.button === 4) forward();
    };
    window.addEventListener('keydown', keys);
    window.addEventListener('mouseup', mouse);
    return () => {
      window.removeEventListener('keydown', keys);
      window.removeEventListener('mouseup', mouse);
    };
  }, [back, choose, forward]);

  useEffect(() => {
    if (!isTauri()) return;
    const stop = getCurrentWebview().onDragDropEvent(({ payload }) => {
      setDropping(payload.type === 'enter' || payload.type === 'over');
      if (payload.type === 'drop' && payload.paths[0]) {
        const path = payload.paths[0];
        void openSample('open', { path }, path.split(/[\\/]/).pop() ?? path);
      }
    });
    return () => void stop.then((off) => off());
  }, [openSample]);

  const page: Page = !sample && SAMPLE_PAGES.includes(place.page) ? 'inicio' : place.page;
  const active = app.jobs.filter((job) => job.state === 'rodando').length;

  const item = (entry: Entry, extra?: ReactNode) => (
    <button
      key={entry.page}
      className={page === entry.page ? 'active' : ''}
      aria-current={page === entry.page ? 'page' : undefined}
      onClick={() => go({ page: entry.page })}
    >
      <entry.icon size={17} strokeWidth={1.8} />
      <span>{entry.name}</span>
      {extra}
    </button>
  );

  return (
    <div className="shell">
      <nav className="rail" aria-label="Páginas">
        <div className="brand">Sentinel Lab</div>
        {item({ page: 'inicio', name: 'Início', icon: House })}
        {sample && (
          <div className="group">
            {SAMPLE_NAV.filter((entry) => useful(entry.page, sample)).map((entry) =>
              item(entry, entry.badge && <small>{count(entry.badge(sample))}</small>),
            )}
          </div>
        )}
        <span className="spacer" />
        {item({ page: 'pasta', name: 'Analisar pasta', icon: FolderSearch })}
        {item(
          { page: 'regras', name: 'Regras', icon: ScrollText },
          app.snippets.length > 0 && <small className="badge busy">{app.snippets.length}</small>,
        )}
        {item(
          { page: 'tarefas', name: 'Tarefas', icon: ListChecks },
          active > 0 && <small className="badge busy">{active}</small>,
        )}
        {item(
          { page: 'erros', name: 'Erros', icon: CircleAlert },
          app.unread > 0 && <small className="badge bad">{app.unread}</small>,
        )}
        {item({ page: 'configuracoes', name: 'Configurações', icon: Settings })}
      </nav>

      <header className="top">
        <button className="icon" title="Voltar (Alt+←)" disabled={!app.canBack} onClick={back}>
          <ArrowLeft size={17} />
        </button>
        <button
          className="icon"
          title="Avançar (Alt+→)"
          disabled={!app.canForward}
          onClick={forward}
        >
          <ArrowRight size={17} />
        </button>
        <div className="sample-name">
          {sample ? (
            <>
              <strong title={sample.path}>{sample.name}</strong>
              <span className="muted">
                {sample.kindLabel}, {bytes(sample.size)}
              </span>
              {sample.parent && (
                <button
                  className="link"
                  onClick={() =>
                    void openSample('open', { path: sample.parent!.path }, sample.parent!.name)
                  }
                >
                  Voltar para {sample.parent.name}
                </button>
              )}
            </>
          ) : (
            <span className="muted">Nenhuma amostra aberta</span>
          )}
        </div>
        <SavePatched />
        <button className="search-button" onClick={() => setSearching(true)}>
          <SearchIcon size={15} />
          <span>Buscar</span>
          <kbd>Ctrl K</kbd>
        </button>
        <button
          onClick={() => void choose()}
          disabled={!!app.opening}
          title="Abrir arquivo (Ctrl+O)"
        >
          <FolderOpen size={16} /> Abrir
        </button>
      </header>
      <FileMap />

      <main className="page">
        {!app.ready ? (
          <div className="empty">
            <Spinner />
          </div>
        ) : (
          <Guard key={`${page}-${sample?.sha256 ?? ''}`}>
            {page === 'inicio' && <Home />}
            {page === 'resumo' && <Summary />}
            {page === 'codigo' && <Code />}
            {page === 'textos' && <Texts />}
            {page === 'importacoes' && <Imports />}
            {page === 'bytes' && <Bytes />}
            {page === 'pacote' && <PackagePage />}
            {page === 'relatorio' && <Report />}
            {page === 'comparar' && <Compare />}
            {page === 'alteracoes' && <Changes />}
            {page === 'pasta' && <Batch />}
            {page === 'regras' && <Rules />}
            {page === 'tarefas' && <Tasks />}
            {page === 'erros' && <Errors />}
            {page === 'configuracoes' && <SettingsPage />}
          </Guard>
        )}
      </main>

      {searching && <Search onClose={() => setSearching(false)} />}
      {app.opening && (
        <div className="overlay center" role="status">
          <div className="loading">
            <Spinner /> Analisando {app.opening}
          </div>
        </div>
      )}
      {dropping && <div className="overlay center drop-hint">Solte para analisar</div>}
      {app.question && (
        <div className="overlay center">
          <div className="dialog" role="alertdialog" aria-label={app.question.title}>
            <h2>{app.question.title}</h2>
            <p>{app.question.text}</p>
            <div className="actions">
              <button autoFocus onClick={() => app.answer(false)}>
                Cancelar
              </button>
              <button
                className={app.question.danger ? 'danger' : 'primary'}
                onClick={() => app.answer(true)}
              >
                {app.question.action}
              </button>
            </div>
          </div>
        </div>
      )}
      <div className="toasts" aria-live="polite">
        {app.toasts.map((toast) => (
          <div key={toast.id} className={`toast ${toast.tone}`}>
            {toast.tone === 'erro' ? <CircleAlert size={17} /> : <CircleCheck size={17} />}
            <div>
              <strong>{toast.message}</strong>
              {toast.hint && <p>{toast.hint}</p>}
              {toast.tone === 'erro' && (
                <button
                  className="link"
                  onClick={() => {
                    go({ page: (toast.page || 'erros') as Page });
                    app.dismiss(toast.id);
                  }}
                >
                  {toast.page === 'configuracoes'
                    ? 'Abrir Configurações'
                    : toast.page === 'tarefas'
                      ? 'Ver a tarefa'
                      : 'Ver detalhes'}
                </button>
              )}
            </div>
            <button className="icon" title="Fechar aviso" onClick={() => app.dismiss(toast.id)}>
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
