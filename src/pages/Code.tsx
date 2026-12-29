import {
  Bookmark,
  Braces,
  Columns2,
  ExternalLink,
  FileCode2,
  MessageSquare,
  PencilLine,
  Play,
  RefreshCw,
  ScrollText,
  Tags,
  Workflow,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { call } from '../api';
import { bytes, count, plural } from '../format';
import { useApp, useKept, useLoad } from '../store';
import type { FunctionDetail, FunctionItem, Line, Place, Target } from '../types';
import { CodeText } from '../ui/CodeText';
import { CopyPrompt, Editable, Empty, Spinner, Users } from '../ui/common';
import { Graph } from '../ui/Graph';
import { VirtualList } from '../ui/VirtualList';
import { Folder } from './Folder';
import { Names } from './Names';

const NAMES: Record<string, string> = {
  jadx: 'Java (JADX)',
  apktool: 'Smali e recursos (Apktool)',
  ilspy: 'C# (ILSpy)',
  python: 'Python (PyInstaller)',
};

/** Código da amostra: funções do próprio arquivo e pastas recuperadas pelas ferramentas. */
export function Code() {
  const { sample, place, go, tools, run, runningJob, ask } = useApp();
  if (!sample) return null;
  const edits = sample.edits.length;
  async function start(id: string) {
    const yes =
      id !== 'apktool' ||
      !edits ||
      (await ask({
        title: 'Extrair de novo apaga suas edições',
        text: `${plural(edits, 'arquivo editado volta', 'arquivos editados voltam')} ao original. Para gerar o APK com as edições, use Remontar APK.`,
        action: 'Extrair e perder edições',
        danger: true,
      }));
    if (yes) await run(id);
  }
  const hasFunctions = sample.counts.functions > 0;
  const folder = place.tool && sample.outputs.includes(place.tool) ? place.tool : '';
  const naming = place.tool === 'nomes' && hasFunctions;
  const extracting = runningJob('python');
  const view = folder || (hasFunctions ? '' : (sample.outputs[0] ?? ''));

  return (
    <div className="stack">
      <div className="toolbar tabs">
        {hasFunctions && (
          <button className={view || naming ? '' : 'active'} onClick={() => go({ page: 'codigo' })}>
            Funções
          </button>
        )}
        {sample.outputs.map((tool) => (
          <button
            key={tool}
            className={view === tool ? 'active' : ''}
            onClick={() => go({ page: 'codigo', tool })}
          >
            {NAMES[tool]}
          </button>
        ))}
        {hasFunctions && !sample.python && (
          <button
            className={naming ? 'active' : ''}
            onClick={() => go({ page: 'codigo', tool: 'nomes' })}
          >
            <Tags size={14} /> Sugerir nomes
          </button>
        )}
        <span className="spacer" />
        {sample.python && (
          <button disabled={!!extracting} onClick={() => void run('python')}>
            {extracting ? (
              <Spinner />
            ) : sample.outputs.includes('python') ? (
              <RefreshCw size={14} />
            ) : (
              <Play size={14} />
            )}
            {sample.outputs.includes('python') ? 'Extrair o Python de novo' : 'Extrair o Python'}
          </button>
        )}
        {sample.tools.map((id) => {
          const tool = tools.find((item) => item.id === id);
          const job = runningJob(id);
          if (!tool) return null;
          const done =
            sample.outputs.includes(id) || (id === 'ghidra' && sample.counts.decompiled > 0);
          if (job) {
            return (
              <button key={id} onClick={() => go({ page: 'tarefas' })}>
                <Spinner /> {tool.name}
                {job.percent !== null && ` ${job.percent}%`}
              </button>
            );
          }
          return (
            <button
              key={id}
              title={tool.state === 'ok' ? tool.purpose : tool.message}
              onClick={() => (tool.state === 'ok' ? void start(id) : go({ page: 'configuracoes' }))}
            >
              {done ? <RefreshCw size={14} /> : <Play size={14} />}
              {tool.state === 'ok'
                ? `${done ? 'Refazer com' : id === 'ghidra' ? 'Descompilar tudo com' : 'Recuperar com'} ${tool.name}`
                : `Configurar ${tool.name}`}
            </button>
          );
        })}
      </div>
      {naming ? (
        <Names />
      ) : view ? (
        <Folder key={view} tool={view} place={place} />
      ) : hasFunctions ? (
        <Functions place={place} />
      ) : (
        <Empty icon={FileCode2} title="Ainda não há código para mostrar">
          <p>
            {sample.tools.length
              ? 'Use uma das ferramentas acima para recuperar o código deste arquivo.'
              : 'Este tipo de arquivo não tem código que o app saiba recuperar.'}
          </p>
        </Empty>
      )}
    </div>
  );
}

function Functions({ place }: { place: Place }) {
  const { sample, go } = useApp();
  const [query, setQuery] = useKept('codigo.filtro', '');
  const [sort, setSort] = useKept('codigo.ordem', '');
  const [only, setOnly] = useKept('codigo.mostrar', '');
  const { data, loading } = useLoad<{ total: number; items: FunctionItem[] }>(
    'functions',
    { query, sort, only },
    query ? 150 : 0,
  );
  const items = data?.items ?? [];
  const isDex = !sample?.sections.length;
  const id = place.id ?? sample?.entry ?? items[0]?.id;
  const selected = items.findIndex((item) => item.id === id);

  return (
    <div className="columns">
      <aside className="side">
        <div className="toolbar">
          <input
            type="search"
            value={query}
            placeholder={isDex ? 'Filtrar métodos e classes' : 'Filtrar funções'}
            aria-label="Filtrar funções"
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
        <div className="toolbar">
          <select
            aria-label="Mostrar"
            value={only}
            onChange={(event) => setOnly(event.target.value)}
          >
            <option value="">Todas</option>
            <option value="marcadas">Marcadas</option>
            <option value="minhas">Com nome ou comentário meu</option>
            {!isDex && <option value="descompiladas">Descompiladas</option>}
          </select>
          <select
            aria-label="Ordenar"
            value={sort}
            onChange={(event) => setSort(event.target.value)}
          >
            <option value="">Por posição</option>
            <option value="nome">Por nome</option>
            <option value="tamanho">Maiores antes</option>
            <option value="usos">Mais usadas antes</option>
          </select>
        </div>
        <VirtualList
          items={items}
          rowHeight={isDex ? 42 : 27}
          selected={selected}
          onSelect={(index) => go({ page: 'codigo', id: items[index].id })}
          label="Funções"
          render={(item) => (
            <div className="fn" title={`${item.group} ${item.name}, ${bytes(item.size)}`}>
              <span className={`mono name ${item.name.startsWith('sub_') ? 'auto' : ''}`}>
                {item.name}
              </span>
              {isDex && <small>{item.group}</small>}
              {item.mark && <Bookmark size={12} fill="currentColor" />}
              {item.code && !isDex && <Braces size={12} aria-label="Descompilada" />}
            </div>
          )}
        />
        <footer className="muted small">
          {loading && !data ? (
            <Spinner />
          ) : data && data.total > items.length ? (
            `Mostrando ${count(items.length)} de ${count(data.total)}. Filtre para achar o resto.`
          ) : (
            plural(items.length, 'função', 'funções')
          )}
        </footer>
      </aside>
      {id ? (
        <FunctionView key={id} id={id} place={place} />
      ) : (
        <Empty icon={Braces} title="Nenhuma função aqui" />
      )}
    </div>
  );
}

type Mode = 'asm' | 'code' | 'both' | 'graph';
/** Fica fora do componente para valer ao trocar de função. */
let lastMode: Mode = 'both';

function FunctionView({ id, place }: { id: string; place: Place }) {
  const { sample, fail, changed, setFocus, go, goAddress, run, runningJob, tools } = useApp();
  const { data, loading } = useLoad<FunctionDetail>('function', { id });
  const [mode, setModeState] = useState<Mode>(lastMode);
  const [cursor, setCursor] = useState('');
  const [renaming, setRenaming] = useState(false);
  const [commenting, setCommenting] = useState(false);
  const at = place.id === id ? place.at : undefined;
  const isDex = !sample?.sections.length;

  function setMode(next: Mode) {
    lastMode = next;
    setModeState(next);
  }

  // Guarda o endereço, não a posição: alterar bytes pode mudar a quantidade de linhas.
  const selected = data ? data.lines.findIndex((item) => item.at === cursor) : -1;
  const setSelected = (index: number) => setCursor(data?.lines[index]?.at ?? '');

  useEffect(() => setCursor(at ?? ''), [at, place]);
  useEffect(() => {
    if (!isDex) setFocus(data?.lines[Math.max(0, selected)]?.offset ?? null);
    return () => setFocus(null);
  }, [data, selected, setFocus, isDex]);

  // Atalhos consagrados do IDA: N renomeia, ; comenta.
  useEffect(() => {
    const keys = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement;
      if (
        event.ctrlKey ||
        event.altKey ||
        event.metaKey ||
        target.closest('input, textarea, select')
      )
        return;
      if (event.key === 'n') {
        event.preventDefault();
        setRenaming(true);
      }
      if (event.key === ';') {
        event.preventDefault();
        setCommenting(true);
      }
    };
    window.addEventListener('keydown', keys);
    return () => window.removeEventListener('keydown', keys);
  }, []);

  async function edit(command: string, args: object) {
    try {
      await call(command, args);
      changed();
    } catch (problem) {
      fail(problem);
    }
  }

  function follow(target: Target) {
    if (target.kind === 'function') go({ page: 'codigo', id: target.id, at: undefined });
    else if (target.kind === 'import') go({ page: 'importacoes', id: target.id });
    else if (target.kind === 'string') go({ page: 'textos', index: Number(target.id) });
    else if (target.kind === 'local') go({ page: 'codigo', id, at: target.id });
    else void goAddress(target.id);
  }

  const links = useMemo(() => {
    const map = new Map<string, () => void>();
    for (const target of data?.calls ?? []) {
      const name = target.label.split('.').pop() ?? target.label;
      if (name !== data?.name && !map.has(name)) map.set(name, () => follow(target));
    }
    return map;
    // `follow` só depende do id, que já recria o componente.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);

  if (!data) return <div className="empty">{loading ? <Spinner /> : 'Função não encontrada.'}</div>;

  const line: Line | undefined = data.lines[selected];
  const ghidra = tools.find((tool) => tool.id === 'ghidra');
  const job = runningJob('ghidra');
  const find = place.id === id ? place.find : undefined;
  const graph = mode === 'graph' && !!sample?.canGraph && data.lines.length > 0;
  const showAsm = mode !== 'code' || (!data.pseudo && isDex);
  // Lado a lado só quando há o que comparar; metade da tela vazia não ajuda.
  const showCode = mode === 'code' ? data.pseudo || !isDex : mode === 'both' && data.pseudo;
  const comment = line ? line.comment : data.comment;

  return (
    <>
      <section className="center">
        <div className="toolbar function-head">
          <Editable
            className="title mono"
            value={data.name}
            placeholder={data.originalName}
            label="Renomear (N)"
            editing={renaming}
            setEditing={setRenaming}
            onSave={(text) =>
              void edit('rename', { id, text: text.trim() === data.originalName ? '' : text })
            }
          />
          <button className="icon" title="Renomear (N)" onClick={() => setRenaming(true)}>
            <PencilLine size={15} />
          </button>
          <button
            className={`icon ${data.mark ? 'on' : ''}`}
            title={data.mark ? 'Desmarcar' : 'Marcar para voltar depois'}
            aria-pressed={data.mark}
            onClick={() => void edit('mark', { id, on: !data.mark })}
          >
            <Bookmark size={15} fill={data.mark ? 'currentColor' : 'none'} />
          </button>
          <span className="spacer" />
          {!isDex && !data.pseudo && mode !== 'code' && ghidra?.state === 'ok' && (
            <button disabled={!!job} onClick={() => void run('ghidra', id)}>
              {job ? <Spinner /> : <Play size={14} />} Descompilar esta função
            </button>
          )}
          <div className="segmented" role="group" aria-label="Visualização">
            {sample?.canGraph && (
              <button
                aria-pressed={mode === 'graph'}
                title="Fluxograma da função"
                onClick={() => setMode('graph')}
              >
                <Workflow size={15} /> Gráfico
              </button>
            )}
            <button aria-pressed={mode === 'asm'} onClick={() => setMode('asm')}>
              {isDex ? 'Bytecode' : 'Assembly'}
            </button>
            <button
              aria-pressed={mode === 'both'}
              title="Lado a lado"
              onClick={() => setMode('both')}
            >
              <Columns2 size={15} />
            </button>
            <button aria-pressed={mode === 'code'} onClick={() => setMode('code')}>
              {isDex ? 'Java' : 'C'}
            </button>
          </div>
        </div>

        {graph && (
          <Graph lines={data.lines} selected={selected} onSelect={setSelected} follow={follow} />
        )}
        <div hidden={graph} className={`panes ${showAsm && showCode ? 'two' : ''}`}>
          {showAsm && (
            <div className="pane">
              {data.lines.length ? (
                <VirtualList
                  items={data.lines}
                  rowHeight={21}
                  selected={selected}
                  onSelect={setSelected}
                  onOpen={(index) => {
                    const target = data.lines[index].target;
                    if (target) follow(target);
                  }}
                  className={`mono asm ${isDex ? 'dex' : ''}`}
                  label="Instruções"
                  render={(item) => <Instruction line={item} follow={follow} />}
                />
              ) : (
                <Empty icon={Braces} title="Sem instruções para mostrar">
                  <p>
                    {isDex
                      ? 'O método é abstrato ou está em uma biblioteca nativa (.so).'
                      : 'O código não está no arquivo ou a arquitetura não é suportada.'}
                  </p>
                </Empty>
              )}
            </div>
          )}
          {showCode && (
            <div className="pane">
              {data.pseudo ? (
                <CodeText
                  code={data.pseudo.code}
                  path={data.pseudo.path ?? 'funcao.c'}
                  line={find ? null : data.pseudo.line}
                  find={find}
                  links={links}
                />
              ) : (
                <Empty icon={FileCode2} title="Ainda sem pseudocódigo">
                  <p>O Ghidra transforma esta função em C aproximado.</p>
                  {ghidra?.state === 'ok' ? (
                    <button
                      className="primary"
                      disabled={!!job}
                      onClick={() => void run('ghidra', id)}
                    >
                      {job ? <Spinner /> : <Play size={15} />}
                      {job ? 'Ghidra em andamento' : 'Descompilar esta função'}
                    </button>
                  ) : (
                    <button onClick={() => go({ page: 'configuracoes' })}>
                      Configurar o Ghidra
                    </button>
                  )}
                </Empty>
              )}
            </div>
          )}
        </div>
        {data.truncated && (
          <p className="muted small pad">Função muito longa: só o começo é mostrado.</p>
        )}
        {line && <Actions owner={id} line={line} edit={edit} comment={() => setCommenting(true)} />}
      </section>

      <aside className="side right">
        <h3>{line ? `Comentário em ${line.at}` : 'Comentário'}</h3>
        <Editable
          key={line?.at ?? id}
          className="comment"
          value={comment ?? ''}
          placeholder="Escreva o que descobriu"
          label="Comentar (;)"
          editing={commenting}
          setEditing={setCommenting}
          onSave={(text) => void edit('comment', { id: line?.note ?? id, text })}
        />
        <h3>Entender com uma IA</h3>
        <div className="next">
          <CopyPrompt id={id} label="Copiar função" />
          {data.calls.some((target) => target.kind === 'function') && (
            <CopyPrompt id={id} deep label="Copiar com as que ela chama" />
          )}
        </div>
        {sample?.kind === 'apk' && <h3>Modificar</h3>}
        {data.smali ? (
          <button onClick={() => go({ page: 'codigo', tool: 'apktool', ...data.smali! })}>
            <PencilLine size={14} /> Editar no Smali
          </button>
        ) : (
          sample?.kind === 'apk' && (
            <p className="muted small">
              Use Recuperar com Apktool, no alto da página. Depois este método pode ser editado e o
              APK, remontado.
            </p>
          )
        )}
        <h3>Quem chama</h3>
        <Users
          users={data.callers}
          empty="Ninguém diretamente. Pode ser chamada pelo sistema ou por um ponteiro."
        />
        <h3>O que ela chama</h3>
        <Targets list={data.calls} follow={follow} />
        <h3>Textos usados</h3>
        <Targets list={data.strings} follow={follow} />
        <h3>Detalhes</h3>
        <dl className="mini">
          {data.signature && (
            <>
              <dt>Assinatura</dt>
              <dd className="mono breakable">{data.signature}</dd>
            </>
          )}
          <dt>{isDex ? 'Classe' : 'Endereço'}</dt>
          <dd className="mono breakable">{isDex ? data.group : id}</dd>
          <dt>Tamanho</dt>
          <dd>{bytes(data.size)}</dd>
          <dt>Encontrada por</dt>
          <dd>{data.origin}</dd>
          {data.name !== data.originalName && (
            <>
              <dt>Nome original</dt>
              <dd className="mono breakable">{data.originalName}</dd>
            </>
          )}
        </dl>
        {data.pseudo?.path && (
          <button
            onClick={() =>
              go({
                page: 'codigo',
                tool: 'jadx',
                path: data.pseudo!.path,
                line: data.pseudo!.line ?? undefined,
              })
            }
          >
            <ExternalLink size={14} /> Abrir a classe no JADX
          </button>
        )}
      </aside>
    </>
  );
}

function Targets({ list, follow }: { list: Target[]; follow: (target: Target) => void }) {
  if (!list.length) return <p className="muted small">Nada.</p>;
  return (
    <ul className="links">
      {list.map((target) => (
        <li key={target.id}>
          <button
            className={`to-${target.kind}`}
            title={target.label}
            onClick={() => follow(target)}
          >
            <span className="name">{target.label}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function Instruction({ line, follow }: { line: Line; follow: (target: Target) => void }) {
  const target = line.target;
  // No DEX o texto e o método já aparecem nos argumentos; repetir só atrapalha.
  const repeated = target && target.kind !== 'local' && line.at.startsWith(':');
  return (
    <div className={`ins ${line.changed ? 'changed' : ''}`}>
      <span className="at">{line.at.replace(/^0x/, '')}</span>
      <span className={`op ${line.flow}`}>{line.op}</span>
      {target && (repeated || target.kind === 'local') ? (
        <button
          className={`args to-${target.kind}`}
          tabIndex={-1}
          title={line.args}
          onClick={(event) => {
            event.stopPropagation();
            follow(target);
          }}
        >
          {line.args}
        </button>
      ) : (
        <span className="args" title={line.args}>
          {line.args}
        </span>
      )}
      {target?.label && !repeated && (
        <button
          className={`target to-${target.kind}`}
          tabIndex={-1}
          title={target.label}
          onClick={(event) => {
            event.stopPropagation();
            follow(target);
          }}
        >
          {target.kind === 'string' ? `"${target.label}"` : target.label}
        </button>
      )}
      {line.comment && <span className="note">{line.comment}</span>}
    </div>
  );
}

function Actions({
  owner,
  line,
  edit,
  comment,
}: {
  owner: string;
  line: Line;
  edit: (command: string, args: object) => Promise<void>;
  comment: () => void;
}) {
  const { sample, go, refresh, addSnippet } = useApp();
  const patch = (command: string, args: object) => void edit(command, args).then(refresh);
  return (
    <div className="toolbar actions-bar">
      <span className="mono muted">{line.bytes.replace(/(..)/g, '$1 ').trim()}</span>
      <span className="spacer" />
      <button onClick={comment}>
        <MessageSquare size={14} /> Comentar
      </button>
      <button
        title="Usa 8 instruções a partir desta, com ?? nos endereços"
        onClick={() => void addSnippet({ kind: 'codigo', id: owner, target: line.at, len: 8 })}
      >
        <ScrollText size={14} /> Usar em regra
      </button>
      {sample?.canPatch && (
        <>
          {line.flow === 'branch' && (
            <button
              title="Troca a condição: o que ia para um lado passa a ir para o outro"
              onClick={() => patch('patchCode', { id: line.at, action: 'inverter' })}
            >
              Inverter salto
            </button>
          )}
          <button
            title="Troca por NOP, que não faz nada"
            onClick={() => patch('patchCode', { id: line.at, action: 'nop' })}
          >
            Anular instrução
          </button>
          {line.changed && (
            <button
              onClick={() =>
                patch('undoPatches', { offset: line.offset, len: line.bytes.length / 2 })
              }
            >
              Desfazer
            </button>
          )}
        </>
      )}
      {!!sample?.sections.length && (
        <button onClick={() => go({ page: 'bytes', offset: line.offset })}>Ver em bytes</button>
      )}
    </div>
  );
}
