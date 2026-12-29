import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { call, pickFile, pickFolder, toError } from './api';
import type {
  AppError,
  Comparison,
  Event,
  Job,
  Page,
  Place,
  Recent,
  Sample,
  Settings,
  Tool,
} from './types';
import type { Snippet } from './yara';

export type Toast = {
  id: number;
  tone: 'ok' | 'erro';
  message: string;
  hint?: string;
  page?: string;
};
export type Question = { title: string; text: string; action: string; danger?: boolean };

type Start = {
  settings: Settings;
  defaults: Settings;
  dataDir: string;
  version: string;
  recents: Recent[];
  current: Sample | null;
};

type App = {
  ready: boolean;
  start: Start | null;
  settings: Settings;
  saveSettings: (change: Partial<Settings>) => Promise<void>;
  sample: Sample | null;
  refresh: () => Promise<void>;
  recents: Recent[];
  reloadRecents: () => Promise<void>;
  tools: Tool[];
  detecting: boolean;
  detect: () => Promise<void>;
  jobs: Job[];
  run: (tool: string, target?: string) => Promise<void>;
  /** Roda em sequência as ferramentas que faltam na amostra aberta. */
  runAll: () => Promise<void>;
  /** Sem caminho, pergunta qual pasta. */
  scanFolder: (folder?: string) => Promise<void>;
  runningJob: (tool: string) => Job | undefined;
  events: Event[];
  unread: number;
  reloadEvents: () => Promise<void>;
  readEvents: () => void;
  place: Place;
  go: (place: Place) => void;
  goAddress: (address: string) => Promise<void>;
  back: () => void;
  forward: () => void;
  canBack: boolean;
  canForward: boolean;
  opening: string;
  choose: () => Promise<void>;
  openSample: (command: string, args: object, label: string) => Promise<void>;
  closeSample: () => Promise<void>;
  /** Muda quando nomes, comentários, alterações ou código recuperado mudam. */
  revision: number;
  changed: () => void;
  comparison: Comparison | null;
  setComparison: (comparison: Comparison | null) => void;
  /** Pedaços da análise separados para virar regra YARA. */
  snippets: Snippet[];
  setSnippets: (snippets: Snippet[]) => void;
  addSnippet: (args: object) => Promise<void>;
  focus: number | null;
  setFocus: (offset: number | null) => void;
  toasts: Toast[];
  notify: (message: string) => void;
  fail: (problem: unknown) => void;
  dismiss: (id: number) => void;
  question: Question | null;
  ask: (question: Question) => Promise<boolean>;
  answer: (yes: boolean) => void;
};

const Context = createContext<App | null>(null);

export function useApp(): App {
  const app = useContext(Context);
  if (!app) throw new Error('useApp precisa estar dentro de AppProvider');
  return app;
}

const FALLBACK: Settings = {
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

export function AppProvider({ children }: { children: ReactNode }) {
  const [start, setStart] = useState<Start | null>(null);
  const [ready, setReady] = useState(false);
  const [settings, setSettings] = useState<Settings>(FALLBACK);
  const [sample, setSample] = useState<Sample | null>(null);
  const [recents, setRecents] = useState<Recent[]>([]);
  const [tools, setTools] = useState<Tool[]>([]);
  const [detecting, setDetecting] = useState(false);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [readAt, setReadAt] = useState(0);
  const [history, setHistory] = useState<{ list: Place[]; at: number }>({
    list: [{ page: 'inicio' }],
    at: 0,
  });
  const [opening, setOpening] = useState('');
  const [revision, setRevision] = useState(0);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [snippets, setSnippets] = useState<Snippet[]>([]);
  const [focus, setFocus] = useState<number | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [question, setQuestion] = useState<Question | null>(null);
  const resolver = useRef<(yes: boolean) => void>(() => {});
  const toastId = useRef(0);
  const settingsRef = useRef(settings);
  const running = useRef(new Set<number>());

  const place = history.list[history.at];

  const dismiss = useCallback((id: number) => {
    setToasts((list) => list.filter((toast) => toast.id !== id));
  }, []);
  const addToast = useCallback(
    (toast: Omit<Toast, 'id'>) => {
      const id = ++toastId.current;
      setToasts((list) => [...list.slice(-2), { ...toast, id }]);
      window.setTimeout(() => dismiss(id), toast.tone === 'erro' ? 9000 : 3500);
    },
    [dismiss],
  );
  const notify = useCallback((message: string) => addToast({ tone: 'ok', message }), [addToast]);
  const reloadEvents = useCallback(async () => {
    try {
      setEvents(await call<Event[]>('events'));
    } catch {
      // Sem o motor não há registro para mostrar; o erro original já apareceu na tela.
    }
  }, []);
  const fail = useCallback(
    (problem: unknown) => {
      const error: AppError = toError(problem);
      addToast({ tone: 'erro', message: error.message, hint: error.hint, page: error.page });
      void reloadEvents();
    },
    [addToast, reloadEvents],
  );

  const go = useCallback((next: Place) => {
    setHistory(({ list, at }) => {
      if (JSON.stringify(list[at]) === JSON.stringify(next)) return { list, at };
      const kept = [...list.slice(Math.max(0, at - 98), at + 1), next];
      return { list: kept, at: kept.length - 1 };
    });
  }, []);
  const back = useCallback(
    () => setHistory(({ list, at }) => ({ list, at: Math.max(0, at - 1) })),
    [],
  );
  const forward = useCallback(
    () => setHistory(({ list, at }) => ({ list, at: Math.min(list.length - 1, at + 1) })),
    [],
  );
  const goAddress = useCallback(
    async (address: string) => {
      try {
        go(await call<Place>('locate', { id: address }));
      } catch (problem) {
        fail(problem);
      }
    },
    [fail, go],
  );

  const changed = useCallback(() => setRevision((value) => value + 1), []);
  const refresh = useCallback(async () => {
    try {
      setSample(await call<Sample | null>('summary'));
      setRevision((value) => value + 1);
    } catch (problem) {
      fail(problem);
    }
  }, [fail]);
  const reloadRecents = useCallback(async () => {
    try {
      setRecents(await call<Recent[]>('recents'));
    } catch (problem) {
      fail(problem);
    }
  }, [fail]);

  const openSample = useCallback(
    async (command: string, args: object, label: string) => {
      setOpening(label);
      try {
        const next = await call<Sample>(command, args);
        setSample(next);
        setComparison(null);
        setFocus(null);
        setRevision((value) => value + 1);
        // O histórico de navegação é da amostra: endereços da anterior não valem na nova.
        setHistory({ list: [{ page: 'inicio' }, { page: 'resumo' }], at: 1 });
        await Promise.all([reloadRecents(), reloadEvents()]);
      } catch (problem) {
        fail(problem);
      } finally {
        setOpening('');
      }
    },
    [fail, reloadEvents, reloadRecents],
  );
  const choose = useCallback(async () => {
    try {
      const path = await pickFile('Abrir arquivo para análise');
      if (path) await openSample('open', { path }, path.split(/[\\/]/).pop() ?? path);
    } catch (problem) {
      fail(problem);
    }
  }, [fail, openSample]);
  const closeSample = useCallback(async () => {
    await call('close').catch(fail);
    setSample(null);
    setComparison(null);
    setHistory({ list: [{ page: 'inicio' }], at: 0 });
    await reloadRecents();
  }, [fail, reloadRecents]);

  const saveSettings = useCallback(
    async (change: Partial<Settings>) => {
      const previous = settingsRef.current;
      const next = { ...previous, ...change };
      settingsRef.current = next;
      setSettings(next);
      try {
        const saved = await call<Settings>('saveSettings', next);
        // Só aplica a resposta se nada mudou enquanto ela vinha.
        if (settingsRef.current === next) {
          settingsRef.current = saved;
          setSettings(saved);
        }
      } catch (problem) {
        if (settingsRef.current === next) {
          settingsRef.current = previous;
          setSettings(previous);
        }
        fail(problem);
      }
    },
    [fail],
  );
  const detect = useCallback(async () => {
    setDetecting(true);
    try {
      setTools(await call<Tool[]>('detectTools'));
    } catch (problem) {
      fail(problem);
    } finally {
      setDetecting(false);
    }
  }, [fail]);

  const pollJobs = useCallback(async () => {
    const list = await call<Job[]>('jobs').catch(() => null);
    if (!list) return;
    setJobs(list);
    const active = new Set(list.filter((job) => job.state === 'rodando').map((job) => job.id));
    const ended = list.filter((job) => running.current.has(job.id) && !active.has(job.id));
    running.current = active;
    for (const job of ended) {
      // Dentro de uma análise completa, o aviso é um só, no fim.
      const whole = list.some(
        (item) =>
          item.tool === 'completa' &&
          item.id < job.id &&
          item.sample === job.sample &&
          (!item.ended || item.ended >= job.started),
      );
      if (whole) continue;
      if (job.state === 'falhou') {
        addToast({ tone: 'erro', message: job.message, hint: job.label, page: 'tarefas' });
      } else {
        addToast({ tone: 'ok', message: `${job.label}: ${job.message}` });
      }
    }
    if (ended.length) {
      await Promise.all([refresh(), reloadEvents()]);
    }
  }, [addToast, refresh, reloadEvents]);
  const begin = useCallback(
    async (command: string, args: object = {}) => {
      try {
        running.current.add(await call<number>(command, args));
        await pollJobs();
      } catch (problem) {
        fail(problem);
      }
    },
    [fail, pollJobs],
  );
  const run = useCallback((tool: string, target = '') => begin('run', { tool, target }), [begin]);
  const runAll = useCallback(() => begin('runAll'), [begin]);
  const scanFolder = useCallback(
    async (folder?: string) => {
      try {
        const path = folder ?? (await pickFolder('Pasta para analisar'));
        if (!path) return;
        await begin('scanFolder', { path });
        go({ page: 'pasta' });
      } catch (problem) {
        fail(problem);
      }
    },
    [begin, fail, go],
  );
  const busy = jobs.some((job) => job.state === 'rodando');
  useEffect(() => {
    if (!busy) return;
    const timer = window.setInterval(() => void pollJobs(), 800);
    return () => window.clearInterval(timer);
  }, [busy, pollJobs]);
  const runningJob = useCallback(
    (tool: string) =>
      jobs.find(
        (job) => job.state === 'rodando' && job.tool === tool && job.sample === sample?.sha256,
      ),
    [jobs, sample?.sha256],
  );

  const addSnippet = useCallback(
    async (args: object) => {
      try {
        const snippet = await call<Snippet>('snippet', args);
        setSnippets((list) =>
          list.some((item) => item.text === snippet.text) ? list : [...list, snippet],
        );
        notify('Trecho separado. Ele está esperando na página Regras.');
      } catch (problem) {
        fail(problem);
      }
    },
    [fail, notify],
  );

  const ask = useCallback((next: Question) => {
    setQuestion(next);
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve;
    });
  }, []);
  const answer = useCallback((yes: boolean) => {
    resolver.current(yes);
    setQuestion(null);
  }, []);

  const booted = useRef(false);
  useEffect(() => {
    if (booted.current) return;
    booted.current = true;
    void (async () => {
      try {
        const first = await call<Start>('start');
        setStart(first);
        settingsRef.current = first.settings;
        setSettings(first.settings);
        setRecents(first.recents);
        setReady(true);
        void detect();
        void reloadEvents();
        void pollJobs();
        const last = first.recents[0];
        if (first.current) {
          setSample(first.current);
        } else if (first.settings.reopenLast && last?.exists) {
          await openSample('open', { path: last.path }, last.name);
        }
      } catch (problem) {
        setReady(true);
        fail(problem);
      }
    })();
  }, [detect, fail, openSample, pollJobs, reloadEvents]);

  const lastEvent = events.find((event) => event.level === 'erro')?.time ?? 0;
  const unread = events.filter((event) => event.level === 'erro' && event.time > readAt).length;
  const readEvents = useCallback(
    () => setReadAt((value) => Math.max(value, lastEvent)),
    [lastEvent],
  );

  const value = useMemo<App>(
    () => ({
      ready,
      start,
      settings,
      saveSettings,
      sample,
      refresh,
      recents,
      reloadRecents,
      tools,
      detecting,
      detect,
      jobs,
      run,
      runAll,
      scanFolder,
      runningJob,
      events,
      unread,
      reloadEvents,
      readEvents,
      place,
      go,
      goAddress,
      back,
      forward,
      canBack: history.at > 0,
      canForward: history.at < history.list.length - 1,
      opening,
      choose,
      openSample,
      closeSample,
      revision,
      changed,
      comparison,
      setComparison,
      snippets,
      setSnippets,
      addSnippet,
      focus,
      setFocus,
      toasts,
      notify,
      fail,
      dismiss,
      question,
      ask,
      answer,
    }),
    [
      ready,
      start,
      settings,
      saveSettings,
      sample,
      refresh,
      recents,
      reloadRecents,
      tools,
      detecting,
      detect,
      jobs,
      run,
      runAll,
      scanFolder,
      runningJob,
      events,
      unread,
      reloadEvents,
      readEvents,
      place,
      go,
      goAddress,
      back,
      forward,
      history,
      opening,
      choose,
      openSample,
      closeSample,
      revision,
      changed,
      comparison,
      snippets,
      addSnippet,
      focus,
      toasts,
      notify,
      fail,
      dismiss,
      question,
      ask,
      answer,
    ],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

const kept = new Map<string, unknown>();

/** Estado de filtro que continua valendo ao sair da página e voltar, enquanto a amostra é a mesma. */
export function useKept<T>(name: string, initial: T, override?: T) {
  const { sample } = useApp();
  const key = `${sample?.sha256}/${name}`;
  const [value, setValue] = useState<T>(
    () => override ?? (kept.has(key) ? (kept.get(key) as T) : initial),
  );
  useEffect(() => void kept.set(key, value), [key, value]);
  return [value, setValue] as const;
}

/** Busca dados do motor e repete quando os argumentos ou a revisão mudam. Ignora respostas atrasadas. */
export function useLoad<T>(command: string | null, args: object = {}, delay = 0) {
  const { revision, fail, sample } = useApp();
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const key = JSON.stringify(args);
  const sha256 = sample?.sha256;
  useEffect(() => {
    if (!command) {
      setData(null);
      return;
    }
    let active = true;
    setLoading(true);
    const timer = window.setTimeout(() => {
      call<T>(command, JSON.parse(key) as object)
        .then((result) => active && setData(result))
        .catch((problem: unknown) => {
          if (!active) return;
          setData(null);
          fail(problem);
        })
        .finally(() => active && setLoading(false));
    }, delay);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [command, key, delay, revision, sha256, fail]);
  return { data, loading };
}

/** Páginas que precisam de uma amostra aberta. */
export const SAMPLE_PAGES: Page[] = [
  'resumo',
  'codigo',
  'textos',
  'importacoes',
  'bytes',
  'pacote',
  'relatorio',
  'comparar',
  'alteracoes',
];
