import { ArrowRightLeft, FolderOpen, GitCompareArrows } from 'lucide-react';
import { useMemo, useState } from 'react';
import { call, pickFile } from '../api';
import { bytes, count, plural } from '../format';
import { useApp, useLoad } from '../store';
import type { Carry, Comparison, FunctionSide, Line, Sides } from '../types';
import { Empty, Spinner } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

type Tab = 'funcoes' | 'textos' | 'importacoes' | 'arquivos' | 'permissoes' | 'dados';
type State = 'mudou' | 'aqui' | 'la';
type Row = { state: State; here?: FunctionSide; there?: FunctionSide; score?: number };

const total = (sides: Sides) => sides.here.total + sides.there.total + (sides.changed?.total ?? 0);

/** Duas versões do mesmo programa: o que mudou, até a instrução. */
export function Compare() {
  const { sample, recents, comparison: data, setComparison, fail } = useApp();
  const [busy, setBusy] = useState(false);
  const [tab, setTab] = useState<Tab>('funcoes');
  if (!sample) return null;

  async function start(path: string | null) {
    if (!path) return;
    setBusy(true);
    try {
      setComparison(await call<Comparison>('compare', { path }));
      setTab('funcoes');
    } catch (problem) {
      fail(problem);
    } finally {
      setBusy(false);
    }
  }
  const options = recents.filter(
    (item) => item.exists && item.sha256 !== sample.sha256 && item.kind === sample.kindLabel,
  );
  const tabs: [Tab, string, number][] = data
    ? [
        ['funcoes', 'Funções', data.counts.changed + data.counts.here + data.counts.there],
        ['textos', 'Textos', total(data.texts)],
        ['importacoes', 'Importações', total(data.imports)],
        ['arquivos', 'Arquivos', total(data.files)],
        ['permissoes', 'Permissões', total(data.permissions)],
        ['dados', 'Dados gerais', data.facts.length],
      ]
    : [];

  return (
    <div className="stack">
      <div className="toolbar">
        <span>
          <strong>{sample.name}</strong> com
        </span>
        <select
          aria-label="Comparar com"
          disabled={busy}
          value=""
          onChange={(event) => void start(event.target.value)}
        >
          <option value="" disabled>
            {data?.name ?? 'Escolher dos recentes'}
          </option>
          {options.map((item) => (
            <option key={item.sha256} value={item.path}>
              {item.name}, {bytes(item.size)}
            </option>
          ))}
        </select>
        <button
          disabled={busy}
          onClick={() => void pickFile('Arquivo para comparar').then((path) => start(path), fail)}
        >
          {busy ? <Spinner /> : <FolderOpen size={14} />} {busy ? 'Comparando' : 'Outro arquivo'}
        </button>
        <span className="spacer" />
        {data && (
          <span className="muted">
            {data.identical
              ? 'São o mesmo arquivo, byte a byte'
              : `${count(data.counts.same)} funções iguais`}
          </span>
        )}
      </div>
      {!data ? (
        <Empty icon={GitCompareArrows} title="Compare com outra versão">
          <p>
            Serve para ver o que uma atualização corrigiu, o que um arquivo modificado tem de
            diferente do original, ou conferir uma cópia que você alterou.
          </p>
        </Empty>
      ) : (
        <>
          <div className="toolbar tabs">
            {tabs
              .filter(([id, , amount]) => amount > 0 || id === 'funcoes')
              .map(([id, name, amount]) => (
                <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>
                  {name} <small>{count(amount)}</small>
                </button>
              ))}
          </div>
          <CarryBar data={data} again={() => start(data.path)} />
          {tab === 'funcoes' && <Functions key={data.sha256} data={data} />}
          {tab === 'textos' && <Lists sides={data.texts} other={data.name} />}
          {tab === 'importacoes' && <Lists sides={data.imports} other={data.name} />}
          {tab === 'arquivos' && <Lists sides={data.files} other={data.name} />}
          {tab === 'permissoes' && <Lists sides={data.permissions} other={data.name} />}
          {tab === 'dados' && (
            <div className="scroll">
              <table className="table">
                <thead>
                  <tr>
                    <th>Campo</th>
                    <th>{sample.name}</th>
                    <th>{data.name}</th>
                  </tr>
                </thead>
                <tbody>
                  {data.facts.map((fact) => (
                    <tr key={fact.label}>
                      <td className="muted">{fact.label}</td>
                      <td className="breakable">{fact.here || 'Não tem'}</td>
                      <td className="breakable">{fact.there || 'Não tem'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}

/** Oferece levar nomes e comentários entre as versões, quando há o que levar. */
function CarryBar({ data, again }: { data: Comparison; again: () => Promise<void> }) {
  const { sample, notify, fail, refresh, reloadRecents } = useApp();
  const { data: plan } = useLoad<{ here: Carry; there: Carry }>('carryPlan', { sha: data.sha256 });
  const [busy, setBusy] = useState(false);
  if (!plan || !sample) return null;
  const sides = [
    { here: true, carry: plan.here, from: data.name, to: sample.name },
    { here: false, carry: plan.there, from: sample.name, to: data.name },
  ];

  async function move(here: boolean, to: string) {
    setBusy(true);
    try {
      const { total } = await call<{ total: number }>('carry', { on: here });
      await Promise.all([refresh(), reloadRecents()]);
      // Os nomes da lista mudaram.
      await again();
      notify(`${plural(total, 'item levado', 'itens levados')} para ${to}`);
    } catch (problem) {
      fail(problem);
    } finally {
      setBusy(false);
    }
  }

  return sides.map(({ here, carry, from, to }) => {
    const parts = [
      carry.names && plural(carry.names, 'nome', 'nomes'),
      carry.comments && plural(carry.comments, 'comentário', 'comentários'),
      carry.marks && plural(carry.marks, 'marcação', 'marcações'),
      carry.notes && 'as anotações',
    ].filter((part): part is string => !!part);
    if (!parts.length) return null;
    return (
      <div className="notice" key={to}>
        <ArrowRightLeft size={17} />
        <p>
          Dá para levar {new Intl.ListFormat('pt-BR').format(parts)} de <strong>{from}</strong> para{' '}
          <strong>{to}</strong>. O que já existe lá não muda.
          {carry.left > 0 &&
            ` ${plural(carry.left, 'item fica', 'itens ficam')} de fora: a função mudou demais ou não existe na outra.`}
        </p>
        <button disabled={busy} onClick={() => void move(here, to)}>
          {busy && <Spinner />} Levar para {to}
        </button>
      </div>
    );
  });
}

function Functions({ data }: { data: Comparison }) {
  const { sample, go } = useApp();
  const [filter, setFilter] = useState<State | ''>('');
  const [query, setQuery] = useState('');
  const rows = useMemo(() => {
    const all: Row[] = [
      ...data.changed.map((item) => ({ state: 'mudou' as const, ...item })),
      ...data.here.map((here) => ({ state: 'aqui' as const, here })),
      ...data.there.map((there) => ({ state: 'la' as const, there })),
    ];
    const needle = query.trim().toLowerCase();
    return all.filter(
      (row) =>
        (!filter || row.state === filter) &&
        `${row.here?.name ?? ''} ${row.there?.name ?? ''}`.toLowerCase().includes(needle),
    );
  }, [data, filter, query]);
  const [chosen, setChosen] = useState<Row | null>(rows[0] ?? null);
  const pair =
    chosen?.here && chosen.there ? { id: chosen.here.id, target: chosen.there.id } : null;
  const { data: diff, loading } = useLoad<{
    here: string;
    there: string;
    rows: { same: boolean; here: Line | null; there: Line | null }[];
  }>(pair ? 'compareFunction' : null, pair ?? {});
  const names: Record<State, string> = { mudou: 'mudou', aqui: 'só nesta', la: 'só na outra' };

  return (
    <div className="columns">
      <aside className="side wide">
        <div className="toolbar">
          <input
            type="search"
            value={query}
            placeholder="Filtrar funções"
            aria-label="Filtrar funções"
            onChange={(event) => setQuery(event.target.value)}
          />
          <select
            aria-label="Mostrar"
            value={filter}
            onChange={(event) => setFilter(event.target.value as State | '')}
          >
            <option value="">Todas</option>
            <option value="mudou">Mudaram ({count(data.counts.changed)})</option>
            <option value="aqui">Só nesta ({count(data.counts.here)})</option>
            <option value="la">Só na outra ({count(data.counts.there)})</option>
          </select>
        </div>
        <VirtualList
          items={rows}
          rowHeight={42}
          selected={rows.findIndex(
            (row) => row.here?.id === chosen?.here?.id && row.there?.id === chosen?.there?.id,
          )}
          label="Funções diferentes"
          onSelect={(index) => setChosen(rows[index])}
          render={(row) => (
            <div className="fn" title={(row.here ?? row.there)!.name}>
              <span className="mono name">{(row.here ?? row.there)!.name}</span>
              <small className={`diff-${row.state}`}>
                {names[row.state]}
                {row.score !== undefined && `, ${row.score}% parecida`}
              </small>
            </div>
          )}
        />
      </aside>
      <section className="center">
        {!rows.length && !query && !filter ? (
          <Empty icon={GitCompareArrows} title="Nenhuma função mudou">
            <p>Se há diferença, ela está nos textos, nos dados ou nos arquivos.</p>
          </Empty>
        ) : !chosen ? (
          <Empty icon={GitCompareArrows} title="Escolha uma função" />
        ) : !pair ? (
          <Empty
            icon={GitCompareArrows}
            title={chosen.here ? `Só existe em ${sample?.name}` : `Só existe em ${data.name}`}
          >
            <p className="mono breakable">{(chosen.here ?? chosen.there)!.name}</p>
            {chosen.here && (
              <button onClick={() => go({ page: 'codigo', id: chosen.here!.id })}>
                Ver o código
              </button>
            )}
            {chosen.there && <p>Abra {data.name} para ver o código dela.</p>}
          </Empty>
        ) : diff ? (
          <>
            <div className="diff-head mono">
              <button
                className="link"
                title="Abrir em Código"
                onClick={() => go({ page: 'codigo', id: pair.id })}
              >
                {diff.here}
              </button>
              <span>{diff.there}</span>
            </div>
            <VirtualList
              items={diff.rows}
              rowHeight={21}
              className="mono diff"
              label="Instruções lado a lado"
              selected={diff.rows.findIndex((row) => !row.same)}
              render={(row) => (
                <div className={`diff-row ${row.same ? '' : 'different'}`}>
                  <Side line={row.here} />
                  <Side line={row.there} />
                </div>
              )}
            />
          </>
        ) : (
          <div className="empty">{loading && <Spinner />}</div>
        )}
      </section>
    </div>
  );
}

function Side({ line }: { line: Line | null }) {
  if (!line) return <span className="gap" />;
  const text = line.target?.label && !line.at.startsWith(':') ? line.target.label : '';
  return (
    <span className="ins" title={`${line.op} ${line.args} ${text}`}>
      <span className="at">{line.at.replace(/^0x/, '')}</span>
      <span className={`op ${line.flow}`}>{line.op}</span>
      <span>{line.args}</span>
      {text && (
        <span className={`to-${line.target!.kind}`}>
          {line.target!.kind === 'string' ? `"${text}"` : text}
        </span>
      )}
    </span>
  );
}

function Lists({ sides, other }: { sides: Sides; other: string }) {
  const { sample } = useApp();
  const columns = [
    [`Só em ${sample?.name}`, sides.here],
    [`Só em ${other}`, sides.there],
    ['Conteúdo diferente', sides.changed],
  ] as const;
  return (
    <div className="columns lists">
      {columns.map(
        ([title, list]) =>
          list && (
            <section className="center" key={title}>
              <h3>
                {title} <small className="muted">{count(list.total)}</small>
              </h3>
              <VirtualList
                items={list.items}
                rowHeight={26}
                label={title}
                render={(item) => (
                  <span className="mono value" title={item}>
                    {item}
                  </span>
                )}
              />
              {list.total > list.items.length && (
                <p className="muted small pad">
                  Mostrando os primeiros {count(list.items.length)}.
                </p>
              )}
            </section>
          ),
      )}
    </div>
  );
}
